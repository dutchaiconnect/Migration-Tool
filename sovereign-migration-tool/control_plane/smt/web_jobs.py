"""Job screens: list, create, detail with stage tracker, approval, start, cancel, re-run."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import jobs as jobsvc
from .audit import parse_detail
from .config import get_settings
from .db import get_db
from .deps import Auth, check_csrf, client_ip, require_auth, require_role
from .models import ROLE_ENGINEER, AuditEvent
from .users import ServiceError
from .web import redirect, render

router = APIRouter()

STAGES = [
    ("credentials", "0 Credentials"), ("inventory", "1 Inventory"), ("handshake", "2 Handshake"),
    ("classify", "3 Classification"), ("estimate", "4 Estimate"), ("plan", "5 Plan"),
]


def _agent_options(db: Session, auth: Auth) -> list[dict]:
    out = []
    for a in jobsvc.list_agents(db, auth.tenant_id):
        if a.status == "active":
            out.append({"agent": a, "online": jobsvc.agent_online(a), "profiles": jobsvc.agent_profiles(a)})
    return out


def _split(value: str) -> tuple[str, str]:
    agent_id, _, profile = (value or "").partition(":")
    return agent_id, profile


@router.get("/jobs")
def jobs_list(request: Request, auth: Auth = Depends(require_auth), db: Session = Depends(get_db)):
    return render(request, "jobs.html", auth, jobs=jobsvc.list_jobs(db, auth))


@router.get("/jobs/new")
def job_new(request: Request, auth: Auth = Depends(require_role(ROLE_ENGINEER)), db: Session = Depends(get_db)):
    return render(request, "job_new.html", auth, options=_agent_options(db, auth))


@router.post("/jobs")
def job_create(request: Request, name: str = Form(""), source: str = Form(""), source_container: str = Form(""),
               target: str = Form(""), target_bucket: str = Form(""), csrf: str = Form(""),
               auth: Auth = Depends(require_role(ROLE_ENGINEER)), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        a1, p1 = _split(source)
        a2, p2 = _split(target)
        if not a1 or a1 != a2:
            raise ServiceError("Source and target profiles must belong to the same agent.")
        job = jobsvc.create_job(db, auth, name=name, agent_id=a1, source_profile=p1,
                                source_container=source_container.strip(), target_profile=p2,
                                target_bucket=target_bucket.strip(), ip=client_ip(request))
    except ServiceError as e:
        return render(request, "job_new.html", auth, status=e.status, error=e.message,
                      options=_agent_options(db, auth), form={"name": name, "source_container": source_container,
                                                              "target_bucket": target_bucket})
    return redirect(f"/jobs/{job.id}", "job_created")


def _detail(request, auth, db, job, status=200, **ctx):
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.target_id == job.id)
                             .order_by(AuditEvent.seq.desc()).limit(30)))
    discovery = jobsvc.load(job, "discovery_json")
    stages = {s["name"]: s for s in discovery.get("stages", [])}
    active = job.status in jobsvc.ACTIVE_DISCOVERY + jobsvc.ACTIVE_MIGRATION
    progress = jobsvc.load(job, "progress_json")
    return render(request, "job_detail.html", auth, status=status, job=job, plan=jobsvc.load(job, "plan_json"),
                  discovery=discovery, stages=stages, stage_list=STAGES, progress=progress,
                  report=jobsvc.load(job, "report_json"), approval=jobsvc.current_approval(db, job),
                  events=events, detail=parse_detail, refresh=active,
                  can_approve=jobsvc.can_approve(auth, job), can_start=jobsvc.can_start(auth, job),
                  can_cancel=jobsvc.can_cancel(auth, job), **ctx)


@router.get("/jobs/{job_id}")
def job_detail(job_id: str, request: Request, auth: Auth = Depends(require_auth), db: Session = Depends(get_db)):
    try:
        job = jobsvc.get_job(db, auth, job_id)
    except ServiceError as e:
        return render(request, "error.html", auth, status=e.status, message=e.message)
    return _detail(request, auth, db, job)


def _act(request, auth, db, job_id, fn, flash):
    try:
        job = jobsvc.get_job(db, auth, job_id)
        result = fn(job)
    except ServiceError as e:
        try:
            job = jobsvc.get_job(db, auth, job_id)
        except ServiceError:
            return render(request, "error.html", auth, status=e.status, message=e.message)
        return _detail(request, auth, db, job, status=e.status, error=e.message)
    return redirect(f"/jobs/{result.id}" if hasattr(result, "id") and result.__class__.__name__ == "Job"
                    else f"/jobs/{job_id}", flash)


@router.post("/jobs/{job_id}/decision")
def job_decision(job_id: str, request: Request, decision: str = Form(""), comment: str = Form(""),
                 password: str = Form(""), code: str = Form(""), csrf: str = Form(""),
                 auth: Auth = Depends(require_auth), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    approve = decision == "approve"
    return _act(request, auth, db, job_id,
                lambda job: jobsvc.decide(db, auth, job, approve, comment, password, code, client_ip(request)),
                "approved" if approve else "rejected")


@router.post("/jobs/{job_id}/start")
def job_start(job_id: str, request: Request, csrf: str = Form(""), auth: Auth = Depends(require_auth),
              db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _act(request, auth, db, job_id, lambda job: jobsvc.start_migration(db, auth, job, client_ip(request)),
                "started")


@router.post("/jobs/{job_id}/cancel")
def job_cancel(job_id: str, request: Request, csrf: str = Form(""), auth: Auth = Depends(require_auth),
               db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _act(request, auth, db, job_id, lambda job: jobsvc.cancel_job(db, auth, job, client_ip(request)),
                "cancelled")


@router.post("/jobs/{job_id}/rerun")
def job_rerun(job_id: str, request: Request, csrf: str = Form(""),
              auth: Auth = Depends(require_role(ROLE_ENGINEER)), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _act(request, auth, db, job_id, lambda job: jobsvc.rerun_job(db, auth, job, client_ip(request)),
                "job_created")
