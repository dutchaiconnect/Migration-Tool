"""Agents and jobs: registration, sovereignty checks, discovery, approval, migration lifecycle."""
from __future__ import annotations

import json
import re
from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import planner
from .audit import Actor, record
from .config import get_settings
from .deps import Auth
from .models import (ROLE_ADMIN, ROLE_APPROVER, ROLE_ENGINEER, Agent, Approval, Job, User, utcnow)
from .security import hash_token, new_token, public_key_fingerprint, sha256_hex, sign_obj
from .users import ServiceError, reauthenticate

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,119}$")
SOURCE_TYPES = ("azureblob", "s3", "local")
TARGET_TYPES = ("s3", "local")

ACTIVE_DISCOVERY = ("discovery_queued", "discovery_running")
ACTIVE_MIGRATION = ("migration_queued", "running")
TERMINAL = ("completed", "failed", "cancelled", "rejected", "discovery_failed")
STATUS_LABELS = {
    "discovery_queued": "Discovery queued", "discovery_running": "Discovery running",
    "discovery_failed": "Discovery failed", "plan_ready": "Plan ready (blocked)",
    "awaiting_approval": "Awaiting approval", "approved": "Approved", "rejected": "Rejected",
    "migration_queued": "Migration queued", "running": "Migrating", "completed": "Completed",
    "failed": "Failed", "cancelled": "Cancelled", "stalled": "Stalled",
}


# ------------------------------------------------------------------ agents

def agent_profiles(agent: Agent) -> list[dict]:
    try:
        return json.loads(agent.profiles_json or "[]")
    except ValueError:
        return []


def agent_online(agent: Agent) -> bool:
    return bool(agent.status == "active" and agent.last_seen and
                (utcnow() - agent.last_seen).total_seconds() <= get_settings().agent_online_seconds)


def clean_profiles(raw) -> list[dict]:
    """Profiles are metadata only (name, type, endpoint host, region). Never credentials."""
    out = []
    for p in (raw or [])[:50]:
        if not isinstance(p, dict) or not NAME_RE.match(str(p.get("name", ""))):
            continue
        t = str(p.get("type", ""))[:16]
        out.append({"name": p["name"], "type": t, "endpoint_host": str(p.get("endpoint_host") or "")[:200],
                    "region": str(p.get("region") or "")[:40].lower()})
    return out


def create_agent(db: Session, auth: Auth, name: str, ip: str | None) -> tuple[Agent, str]:
    name = (name or "").strip()
    if not 2 <= len(name) <= 120:
        raise ServiceError("Give the agent a name (2 to 120 characters).")
    raw = new_token(24)
    agent = Agent(tenant_id=auth.tenant_id, name=name, status="pending", reg_token_hash=hash_token(raw),
                  reg_expires_at=utcnow() + timedelta(hours=get_settings().registration_ttl_hours),
                  created_by=auth.user.id)
    db.add(agent)
    db.flush()
    record(db, Actor.user(auth.user), "agent_registration_token_issued", tenant_id=auth.tenant_id,
           target_type="agent", target_id=agent.id, ip=ip, detail={"name": name})
    db.commit()
    return agent, raw


def register_agent(db: Session, token: str, profiles, version: str | None, host: str | None,
                   ip: str | None) -> tuple[Agent, str]:
    agent = db.scalar(select(Agent).where(Agent.reg_token_hash == hash_token(token or "")))
    if (agent is None or agent.status != "pending" or agent.reg_expires_at is None
            or agent.reg_expires_at < utcnow()):
        record(db, Actor.anonymous(), "agent_registration_failed", outcome="denied", ip=ip)
        db.commit()
        raise ServiceError("Invalid or expired registration token.", 401)
    key = new_token(32)
    agent.key_hash = hash_token(key)
    agent.reg_token_hash = None  # single use
    agent.status = "active"
    agent.profiles_json = json.dumps(clean_profiles(profiles))
    agent.version, agent.host = (version or "")[:40] or None, (host or "")[:200] or None
    agent.last_seen = utcnow()
    record(db, Actor.agent(agent), "agent_registered", tenant_id=agent.tenant_id, target_type="agent",
           target_id=agent.id, ip=ip, detail={"version": agent.version, "host": agent.host})
    db.commit()
    return agent, key


def authenticate_agent(db: Session, bearer: str | None) -> Agent | None:
    if not bearer:
        return None
    agent = db.scalar(select(Agent).where(Agent.key_hash == hash_token(bearer)))
    if agent is None or agent.status != "active":
        return None
    return agent


def revoke_agent(db: Session, auth: Auth, agent_id: str, ip: str | None) -> None:
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != auth.tenant_id:
        raise ServiceError("Agent not found.", 404)
    agent.status, agent.key_hash, agent.reg_token_hash = "revoked", None, None
    n = 0
    for j in db.scalars(select(Job).where(Job.agent_id == agent.id,
                                           Job.status.in_(ACTIVE_DISCOVERY + ACTIVE_MIGRATION))):
        j.status, j.failure_reason = "cancelled", "Agent revoked"
        n += 1
    record(db, Actor.user(auth.user), "agent_revoked", tenant_id=auth.tenant_id, target_type="agent",
           target_id=agent.id, ip=ip, detail={"jobs_cancelled": n})
    db.commit()


def list_agents(db: Session, tenant_id: str) -> list[Agent]:
    return list(db.scalars(select(Agent).where(Agent.tenant_id == tenant_id).order_by(Agent.created_at.desc())).unique())


# ------------------------------------------------------------------ sovereignty

def check_target(profile: dict) -> list[str]:
    """Why a target profile is NOT acceptable. Empty list means it is sovereign-compliant."""
    s = get_settings()
    t = profile.get("type")
    if t == "local":
        return [] if s.allow_local_profiles else ["Local profiles are disabled (demo mode is off)."]
    problems = []
    if t != "s3":
        problems.append("The target must be an S3-compatible OVHcloud Object Storage profile.")
    region = (profile.get("region") or "").lower()
    if region not in s.allowed_target_regions:
        problems.append(f"Target region '{region or 'unknown'}' is not in the EU allow-list "
                        f"({', '.join(s.allowed_target_regions)}).")
    host = (profile.get("endpoint_host") or "").lower()
    if not any(host.endswith(suf) for suf in s.allowed_target_suffixes):
        problems.append(f"Target endpoint '{host or 'unknown'}' is not an allowed OVHcloud endpoint "
                        f"({', '.join(s.allowed_target_suffixes)}).")
    elif not host_names_region(host, region):
        # OVHcloud also has non-EU regions under the same domain, so the host must name the declared EU region.
        problems.append(f"Target endpoint '{host}' does not belong to the declared region '{region}'.")
    return problems


def host_names_region(host: str, region: str) -> bool:
    """OVHcloud S3 endpoints look like s3.<region>.io.cloud.ovh.net."""
    labels = host.split(".")
    return len(labels) > 2 and labels[0] == "s3" and labels[1] == region


def check_source(profile: dict) -> list[str]:
    s = get_settings()
    t = profile.get("type")
    if t == "local":
        return [] if s.allow_local_profiles else ["Local profiles are disabled (demo mode is off)."]
    problems = []
    if t not in ("azureblob", "s3"):
        problems.append("The source must be an Azure Blob (or S3-compatible) profile.")
    region = (profile.get("region") or "").lower()
    if s.enforce_source_eu and region not in s.allowed_source_regions:
        problems.append(f"Source region '{region or 'unknown'}' is not in the EU allow-list.")
    return problems


# ------------------------------------------------------------------ job creation

def _profile(agent: Agent, name: str) -> dict | None:
    return next((p for p in agent_profiles(agent) if p["name"] == name), None)


def create_job(db: Session, auth: Auth, *, name: str, agent_id: str, source_profile: str,
               source_container: str, target_profile: str, target_bucket: str, ip: str | None) -> Job:
    name = (name or "").strip()
    if not 3 <= len(name) <= 160:
        raise ServiceError("Give the job a name (3 to 160 characters).")
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != auth.tenant_id or agent.status != "active":
        raise ServiceError("Choose an active agent.")
    src, tgt = _profile(agent, source_profile), _profile(agent, target_profile)
    if src is None or tgt is None:
        raise ServiceError("Choose profiles that the agent has reported.")
    if not CONTAINER_RE.match(source_container or "") or not CONTAINER_RE.match(target_bucket or ""):
        raise ServiceError("Container and bucket names may contain letters, digits, dots, dashes and underscores.")
    problems = check_source(src) + check_target(tgt)
    if problems:
        record(db, Actor.user(auth.user), "sovereignty_violation_blocked", tenant_id=auth.tenant_id,
               target_type="agent", target_id=agent.id, outcome="denied", ip=ip,
               detail={"problems": problems, "target_profile": target_profile})
        db.commit()
        raise ServiceError("Sovereignty check failed: " + " ".join(problems), 422)
    job = Job(tenant_id=auth.tenant_id, name=name, created_by=auth.user.id, agent_id=agent.id,
              status="discovery_queued", phase="discovery", source_profile=src["name"],
              source_container=source_container, source_region=src.get("region") or None,
              target_profile=tgt["name"], target_bucket=target_bucket, target_region=tgt.get("region") or None)
    db.add(job)
    db.flush()
    record(db, Actor.user(auth.user), "job_created", tenant_id=auth.tenant_id, target_type="job",
           target_id=job.id, ip=ip, detail={"agent": agent.id, "source": source_profile, "target": target_profile})
    db.commit()
    return job


def rerun_job(db: Session, auth: Auth, job: Job, ip: str | None) -> Job:
    if job.status not in ("discovery_failed", "plan_ready", "rejected", "failed", "cancelled", "stalled"):
        raise ServiceError("This job cannot be re-run in its current state.")
    return create_job(db, auth, name=f"{job.name} (re-run)"[:160], agent_id=job.agent_id,
                      source_profile=job.source_profile, source_container=job.source_container,
                      target_profile=job.target_profile, target_bucket=job.target_bucket, ip=ip)


# ------------------------------------------------------------------ visibility

def visible_jobs_query(auth: Auth):
    q = select(Job).where(Job.tenant_id == auth.tenant_id)
    if auth.role == ROLE_ENGINEER:
        q = q.where(Job.created_by == auth.user.id)
    return q


def list_jobs(db: Session, auth: Auth, limit: int = 200) -> list[Job]:
    return list(db.scalars(visible_jobs_query(auth).order_by(Job.created_at.desc()).limit(limit)).unique())


def get_job(db: Session, auth: Auth, job_id: str) -> Job:
    job = db.get(Job, job_id)
    if job is None or job.tenant_id != auth.tenant_id:
        raise ServiceError("Job not found.", 404)
    if auth.role == ROLE_ENGINEER and job.created_by != auth.user.id:
        raise ServiceError("Job not found.", 404)  # do not reveal other people's jobs
    return job


def can_start(auth: Auth, job: Job) -> bool:
    return job.status == "approved" and (auth.user.id == job.created_by or auth.role == ROLE_ADMIN) \
        and auth.role in (ROLE_ENGINEER, ROLE_ADMIN)


def can_cancel(auth: Auth, job: Job) -> bool:
    return job.status not in TERMINAL and (auth.user.id == job.created_by or auth.role == ROLE_ADMIN)


def can_approve(auth: Auth, job: Job) -> bool:
    return job.status == "awaiting_approval" and auth.role == ROLE_APPROVER and auth.user.id != job.created_by


def load(job: Job, field: str) -> dict:
    raw = getattr(job, field)
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def current_approval(db: Session, job: Job) -> Approval | None:
    return db.scalar(select(Approval).where(Approval.job_id == job.id, Approval.void.is_(False))
                     .order_by(Approval.created_at.desc()))


# ------------------------------------------------------------------ approval

def approval_proof(a: Approval, job: Job) -> dict:
    return {"job_id": job.id, "plan_hash": a.plan_hash, "decision": a.decision, "approver_id": a.approver_id,
            "created_by": a.created_by_user, "expires_at": a.expires_at.isoformat() + "Z"}


def decide(db: Session, auth: Auth, job: Job, approve: bool, comment: str, password: str, code: str,
           ip: str | None) -> Approval:
    if auth.role != ROLE_APPROVER:
        raise ServiceError("Only compliance approvers can decide on a plan.", 403)
    if auth.user.id == job.created_by:
        record(db, Actor.user(auth.user), "approval_denied", tenant_id=auth.tenant_id, target_type="job",
               target_id=job.id, outcome="denied", ip=ip, detail={"reason": "creator_cannot_approve"})
        db.commit()
        raise ServiceError("You created this job, so you cannot approve it (separation of duties).", 403)
    if job.status != "awaiting_approval" or not job.plan_hash:
        raise ServiceError("This job is not waiting for approval.")
    comment = (comment or "").strip()[:500]
    if not approve and not comment:
        raise ServiceError("Say why you are rejecting the plan.")
    if not reauthenticate(db, auth.user, password, code, ip):
        db.commit()  # persist failure counters and audit
        raise ServiceError("Re-authentication failed. Check your password and a fresh authenticator code.", 403)
    s = get_settings()
    a = Approval(job_id=job.id, approver_id=auth.user.id, decision="approved" if approve else "rejected",
                 comment=comment or None, plan_hash=job.plan_hash, created_by_user=job.created_by,
                 expires_at=utcnow() + timedelta(hours=s.approval_ttl_hours))
    db.add(a)
    db.flush()
    a.signature = sign_obj(approval_proof(a, job))
    job.status = "approved" if approve else "rejected"
    record(db, Actor.user(auth.user), "job_approved" if approve else "job_rejected",
           tenant_id=auth.tenant_id, target_type="job", target_id=job.id, ip=ip,
           detail={"plan_hash": job.plan_hash, "comment": comment})
    db.commit()
    return a


def start_migration(db: Session, auth: Auth, job: Job, ip: str | None) -> None:
    if not can_start(auth, job):
        raise ServiceError("You cannot start this job.", 403)
    a = current_approval(db, job)
    if a is None or a.decision != "approved" or a.plan_hash != job.plan_hash:
        raise ServiceError("No valid approval for the current plan.")
    if a.expires_at < utcnow():
        raise ServiceError("The approval has expired. Re-run discovery and request a new approval.")
    job.status, job.phase, job.cancel_requested = "migration_queued", "migration", False
    record(db, Actor.user(auth.user), "migration_started", tenant_id=auth.tenant_id, target_type="job",
           target_id=job.id, ip=ip)
    db.commit()


def cancel_job(db: Session, auth: Auth, job: Job, ip: str | None) -> None:
    if not can_cancel(auth, job):
        raise ServiceError("You cannot cancel this job.", 403)
    if job.status in ("running", "discovery_running", "migration_queued") and job.lease_expires:
        job.cancel_requested = True  # the agent stops at its next poll/progress call
        label = "cancel_requested"
    else:
        job.status, label = "cancelled", "job_cancelled"
    record(db, Actor.user(auth.user), label, tenant_id=auth.tenant_id, target_type="job",
           target_id=job.id, ip=ip)
    db.commit()


# ------------------------------------------------------------------ agent protocol

def _sign_spec(spec: dict) -> dict:
    return {"spec": spec, "signature": sign_obj(spec)}


def build_spec(db: Session, job: Job, agent: Agent) -> dict:
    s = get_settings()
    now = utcnow()
    spec = {
        "kind": "discovery" if job.phase == "discovery" else "migration",
        "job_id": job.id, "agent_id": agent.id,
        "issued_at": now.isoformat() + "Z",
        "expires_at": (now + timedelta(minutes=s.spec_ttl_minutes)).isoformat() + "Z",
        "source": {"profile": job.source_profile, "container": job.source_container, "region": job.source_region},
        "target": {"profile": job.target_profile, "bucket": job.target_bucket, "region": job.target_region},
        "allowed_target_regions": list(s.allowed_target_regions),
        "allowed_target_suffixes": list(s.allowed_target_suffixes),
    }
    if spec["kind"] == "migration":
        a = current_approval(db, job)
        spec["plan_hash"] = job.plan_hash
        spec["approval"] = {"proof": approval_proof(a, job), "signature": a.signature}
    return _sign_spec(spec)


def poll(db: Session, agent: Agent, profiles, version: str | None) -> dict | None:
    now = utcnow()
    agent.last_seen = now
    if profiles is not None:
        agent.profiles_json = json.dumps(clean_profiles(profiles))
    if version:
        agent.version = version[:40]
    # Reclaim jobs whose agent stopped reporting.
    for j in db.scalars(select(Job).where(Job.agent_id == agent.id, Job.lease_expires < now,
                                           Job.status.in_(("discovery_running", "running")))):
        if j.status == "discovery_running":
            j.status, j.lease_expires = "discovery_queued", None
        else:
            j.status, j.failure_reason, j.lease_expires = "stalled", "Agent stopped reporting", None
            record(db, Actor.system(), "job_stalled", tenant_id=j.tenant_id, target_type="job", target_id=j.id)
    job = db.scalar(select(Job).where(Job.agent_id == agent.id,
                                      Job.status.in_(("discovery_queued", "migration_queued")))
                    .order_by(Job.created_at).limit(1))
    cancel = [j.id for j in db.scalars(select(Job).where(Job.agent_id == agent.id,
                                                          Job.cancel_requested.is_(True),
                                                          Job.status.in_(("running", "discovery_running", "migration_queued"))))]
    if job is None:
        db.commit()
        return {"job": None, "cancel": cancel}
    job.status = "discovery_running" if job.status == "discovery_queued" else "running"
    job.lease_expires = now + timedelta(minutes=get_settings().lease_minutes)
    out = build_spec(db, job, agent)
    record(db, Actor.agent(agent), "job_picked_up", tenant_id=job.tenant_id, target_type="job", target_id=job.id,
           detail={"kind": out["spec"]["kind"]})
    db.commit()
    return {"job": out, "cancel": cancel}


def _agent_job(db: Session, agent: Agent, job_id: str) -> Job:
    job = db.get(Job, job_id)
    if job is None or job.agent_id != agent.id:
        raise ServiceError("Job not found.", 404)
    return job


def _int(v, hi: int = 1 << 62) -> int:
    try:
        return max(0, min(int(v), hi))
    except (TypeError, ValueError):
        return 0


def sanitize_discovery(p: dict) -> dict:
    """Keep only whitelisted aggregate fields. Anything else (e.g. object names) is dropped."""
    inv = p.get("inventory") or {}
    flags = inv.get("flags") or {}
    hs = p.get("handshake") or {}
    sb = inv.get("size_buckets") or {}
    out = {
        "source": {"region": str((p.get("source") or {}).get("region") or "")[:40].lower()},
        "stages": [{"name": str(s.get("name"))[:40], "ok": bool(s.get("ok")), "detail": str(s.get("detail") or "")[:300]}
                   for s in (p.get("stages") or [])[:10] if isinstance(s, dict)],
        "inventory": {
            "object_count": _int(inv.get("object_count")), "total_bytes": _int(inv.get("total_bytes")),
            "largest_object_bytes": _int(inv.get("largest_object_bytes")),
            "small_object_count": _int(inv.get("small_object_count")),
            "size_buckets": {str(k)[:20]: _int(v) for k, v in list(sb.items())[:12]},
            "flags": {k: _int(flags.get(k)) for k in ("key_too_long", "control_chars", "archive_tier",
                                                     "trailing_dot_or_space")},
        },
        "handshake": {"ok": bool(hs.get("ok")), "detail": str(hs.get("detail") or "")[:300],
                      "throughput_mbps": (float(hs["throughput_mbps"]) if isinstance(hs.get("throughput_mbps"), (int, float)) else None),
                      "latency_ms": (float(hs["latency_ms"]) if isinstance(hs.get("latency_ms"), (int, float)) else None)},
    }
    return out


def submit_discovery(db: Session, agent: Agent, job_id: str, payload: dict, ip: str | None) -> Job:
    job = _agent_job(db, agent, job_id)
    if job.status != "discovery_running":
        raise ServiceError("Job is not in discovery.", 409)
    job.lease_expires = None
    if payload.get("failed"):
        job.status = "discovery_failed"
        job.failure_reason = str(payload.get("reason") or "Discovery failed")[:300]
        d = sanitize_discovery(payload)
        job.discovery_json = json.dumps(d)
        record(db, Actor.agent(agent), "discovery_failed", tenant_id=job.tenant_id, target_type="job",
               target_id=job.id, outcome="failure", ip=ip, detail={"reason": job.failure_reason})
        db.commit()
        return job
    d = sanitize_discovery(payload)
    job.discovery_json = json.dumps(d)
    plan, h = planner.build_plan(job, d, get_settings())
    job.plan_json, job.plan_hash = json.dumps(plan), h
    for old in db.scalars(select(Approval).where(Approval.job_id == job.id, Approval.void.is_(False))):
        old.void = True
    job.status = "plan_ready" if plan["blocked"] else "awaiting_approval"
    record(db, Actor.agent(agent), "discovery_completed", tenant_id=job.tenant_id, target_type="job",
           target_id=job.id, ip=ip, detail={"score": plan["score"], "blocked": plan["blocked"], "plan_hash": h})
    db.commit()
    return job


def submit_progress(db: Session, agent: Agent, job_id: str, payload: dict) -> dict:
    job = _agent_job(db, agent, job_id)
    if job.status not in ("running", "discovery_running"):
        return {"cancel": True}
    job.lease_expires = utcnow() + timedelta(minutes=get_settings().lease_minutes)
    job.progress_json = json.dumps({
        "bytes_done": _int(payload.get("bytes_done")), "bytes_total": _int(payload.get("bytes_total")),
        "objects_done": _int(payload.get("objects_done")), "objects_total": _int(payload.get("objects_total")),
        "errors": _int(payload.get("errors")), "stage": str(payload.get("stage") or "")[:40],
        "updated": utcnow().isoformat(),
    })
    cancel = bool(job.cancel_requested)
    db.commit()
    return {"cancel": cancel}


def submit_result(db: Session, agent: Agent, job_id: str, payload: dict, ip: str | None) -> Job:
    job = _agent_job(db, agent, job_id)
    if job.status != "running":
        raise ServiceError("Job is not running.", 409)
    job.lease_expires = None
    ok = bool(payload.get("ok"))
    report = {"ok": ok, "objects_copied": _int(payload.get("objects_copied")),
              "bytes_copied": _int(payload.get("bytes_copied")),
              "verify_differences": _int(payload.get("verify_differences")),
              "verify_matching": _int(payload.get("verify_matching")),
              "errors": _int(payload.get("errors")), "message": str(payload.get("message") or "")[:300],
              "finished": utcnow().isoformat()}
    job.report_json = json.dumps(report)
    if job.cancel_requested:
        job.status = "cancelled"
    elif ok and report["verify_differences"] == 0 and report["errors"] == 0:
        job.status = "completed"
    else:
        job.status, job.failure_reason = "failed", report["message"] or "Verification found differences"
    record(db, Actor.agent(agent), f"migration_{job.status}", tenant_id=job.tenant_id, target_type="job",
           target_id=job.id, outcome="success" if job.status == "completed" else "failure", ip=ip,
           detail={k: report[k] for k in ("objects_copied", "bytes_copied", "verify_differences", "errors")})
    db.commit()
    return job


def public_key_info() -> dict:
    from .security import public_key_pem
    return {"public_key_pem": public_key_pem(), "fingerprint": public_key_fingerprint()}
