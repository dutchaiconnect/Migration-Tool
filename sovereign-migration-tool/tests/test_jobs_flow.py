import json
import re

import pytest
from sqlalchemy import select

from smt import db, jobs
from smt.models import Approval, Job, utcnow
from smt.security import public_key_fingerprint

from helpers import make_admin, make_user, new_client, page_csrf, PW


@pytest.fixture
def world(app, clock):
    admin = make_admin(app, clock)
    eng = make_user(app, admin, clock, "eng@acme.eu", "engineer")
    eng2 = make_user(app, admin, clock, "eng2@acme.eu", "engineer")
    appr = make_user(app, admin, clock, "appr@acme.eu", "approver")
    r = admin.post("/admin/agents", name="paris-agent")
    token = re.search(r'<pre id="tok">([^<]+)</pre>', r.text).group(1)
    profiles = [{"name": "az", "type": "azureblob", "region": "westeurope"},
                {"name": "ovh", "type": "s3", "region": "gra", "endpoint_host": "s3.gra.io.cloud.ovh.net"},
                {"name": "aws", "type": "s3", "region": "us-east-1", "endpoint_host": "s3.amazonaws.com"},
                {"name": "ovh-fake", "type": "s3", "region": "gra", "endpoint_host": "s3.gra.evil.example.com"},
                {"name": "az-us", "type": "azureblob", "region": "eastus"},
                {"name": "ovh-us", "type": "s3", "region": "gra", "endpoint_host": "s3.us-east-va.io.cloud.ovh.net"}]
    agent = new_client(app)
    r = agent.post("/agent/v1/register", json={"token": token, "profiles": profiles, "version": "t", "host": "h"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["fingerprint"] == public_key_fingerprint()
    return dict(admin=admin, eng=eng, eng2=eng2, appr=appr, agent=agent, key=body["agent_key"],
                agent_id=body["agent_id"], app=app)


def H(w):
    return {"Authorization": f"Bearer {w['key']}"}


def src_tgt(w, src="az", tgt="ovh"):
    a = w["agent_id"]
    return {"name": "Finance archive", "source": f"{a}:{src}", "source_container": "invoices",
            "target": f"{a}:{tgt}", "target_bucket": "invoices-eu"}


def create_job(w, **kw):
    r = w["eng"].post("/jobs", **{**src_tgt(w), **kw})
    return r


def job_id(r):
    return r.headers["location"].split("/jobs/")[1].split("?")[0]


def discovery_payload(count=10, total=10_000_000, **extra):
    inv = {"object_count": count, "total_bytes": total, "largest_object_bytes": 2_000_000,
           "small_object_count": 3, "size_buckets": {"lt_1MiB": 3}, "flags": {}}
    inv.update(extra)
    return {"source": {"region": "westeurope"}, "stages": [{"name": "credentials", "ok": True, "detail": "ok"}],
            "inventory": inv, "handshake": {"ok": True, "detail": "ok", "throughput_mbps": 200.0}}


def run_discovery(w, jid, payload=None):
    r = w["agent"].post("/agent/v1/poll", json={}, headers=H(w))
    assert r.json()["job"]["spec"]["job_id"] == jid
    r = w["agent"].post(f"/agent/v1/jobs/{jid}/discovery", json=payload or discovery_payload(), headers=H(w))
    assert r.status_code == 200, r.text
    return r.json()["status"]


def approve(w, jid, who="appr", comment="", clock=None, decision="approve"):
    p = w[who]
    return p.post(f"/jobs/{jid}/decision", decision=decision, comment=comment, password=PW,
                  code=w["clock"].code(p.secret))


@pytest.fixture
def w(world, clock):
    world["clock"] = clock
    return world


def test_sovereignty_blocks_non_eu_and_lookalike_targets(w):
    for tgt in ("aws", "ovh-fake", "ovh-us"):
        r = create_job(w, target=f"{w['agent_id']}:{tgt}")
        assert r.status_code == 422, tgt
        assert "Sovereignty check failed" in r.text
    r = create_job(w, source=f"{w['agent_id']}:az-us")
    assert r.status_code == 422 and "EU allow-list" in r.text
    with db.session_factory()() as s:
        from smt.models import AuditEvent
        assert s.scalar(select(AuditEvent).where(AuditEvent.action == "sovereignty_violation_blocked")) is not None
        assert s.scalars(select(Job)).first() is None


def test_happy_path_lifecycle(w):
    r = create_job(w)
    assert r.status_code == 303
    jid = job_id(r)
    assert run_discovery(w, jid) == "awaiting_approval"
    page = w["eng"].c.get(f"/jobs/{jid}").text
    assert "readiness score" in page and "Approve plan" not in page  # creator cannot approve
    assert approve(w, jid, "appr").status_code == 303
    assert w["eng"].post(f"/jobs/{jid}/start").status_code == 303
    pol = w["agent"].post("/agent/v1/poll", json={}, headers=H(w)).json()
    spec = pol["job"]["spec"]
    assert spec["kind"] == "migration" and spec["plan_hash"] and spec["approval"]["proof"]["decision"] == "approved"
    r = w["agent"].post(f"/agent/v1/jobs/{jid}/result", json={"ok": True, "objects_copied": 10, "bytes_copied": 10_000_000,
                                                              "verify_differences": 0, "verify_matching": 10}, headers=H(w))
    assert r.json()["status"] == "completed"
    assert "Completed" in w["eng"].c.get(f"/jobs/{jid}").text


def test_creator_cannot_approve_even_with_approver_role_check(w):
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    # another engineer cannot even see the job; an admin can see it but may not approve
    assert w["eng2"].post(f"/jobs/{jid}/decision", decision="approve", comment="", password=PW,
                          code=w["clock"].code(w["eng2"].secret)).status_code == 404
    assert w["admin"].post(f"/jobs/{jid}/decision", decision="approve", comment="", password=PW,
                           code=w["clock"].code(w["admin"].secret)).status_code == 403
    # service-level separation of duties: even an approver who created the job is refused
    from smt.deps import Auth
    from smt.models import SessionRecord, User
    with db.session_factory()() as s:
        job = s.get(Job, jid)
        appr = s.scalar(select(User).where(User.email == "appr@acme.eu"))
        job.created_by = appr.id
        s.commit()
    assert approve(w, jid, "appr").status_code == 403


def test_approval_needs_reauth(w):
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    p = w["appr"]
    r = p.post(f"/jobs/{jid}/decision", decision="approve", comment="", password="wrong wrong wrong", code=w["clock"].code(p.secret))
    assert r.status_code == 403
    r = p.post(f"/jobs/{jid}/decision", decision="approve", comment="", password=PW, code="000000")
    assert r.status_code == 403
    with db.session_factory()() as s:
        assert s.get(Job, jid).status == "awaiting_approval"


def test_cannot_start_without_approval_and_rejection_blocks(w):
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    assert w["eng"].post(f"/jobs/{jid}/start").status_code == 403
    assert approve(w, jid, "appr", decision="reject").status_code == 400  # a reason is required
    assert approve(w, jid, "appr", decision="reject", comment="bucket is wrong").status_code == 303
    assert w["eng"].post(f"/jobs/{jid}/start").status_code == 403
    with db.session_factory()() as s:
        assert s.get(Job, jid).status == "rejected"


def test_blocked_plan_cannot_be_approved(w):
    jid = job_id(create_job(w))
    pl = discovery_payload(flags={"key_too_long": 2})
    assert run_discovery(w, jid, pl) == "plan_ready"
    assert approve(w, jid, "appr").status_code == 400
    assert "BLOCKER" in w["eng"].c.get(f"/jobs/{jid}").text


def test_engineers_cannot_see_each_others_jobs(w):
    jid = job_id(create_job(w))
    assert w["eng2"].c.get(f"/jobs/{jid}").status_code == 404
    assert "Finance archive" not in w["eng2"].c.get("/jobs").text
    assert w["eng2"].post(f"/jobs/{jid}/cancel").status_code == 404
    assert w["appr"].c.get(f"/jobs/{jid}").status_code == 200
    assert w["admin"].c.get(f"/jobs/{jid}").status_code == 200


def test_expired_approval_cannot_start(w):
    from datetime import timedelta
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    approve(w, jid, "appr")
    with db.session_factory()() as s:
        a = s.scalar(select(Approval))
        a.expires_at = utcnow() - timedelta(minutes=1)
        s.commit()
    assert w["eng"].post(f"/jobs/{jid}/start").status_code == 400


def test_rediscovery_voids_old_approval(w):
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    approve(w, jid, "appr")
    # force a second discovery on the same job (as a retry would)
    with db.session_factory()() as s:
        s.get(Job, jid).status = "discovery_queued"
        s.commit()
    run_discovery(w, jid, discovery_payload(count=11, total=11_000_000))
    with db.session_factory()() as s:
        assert all(a.void for a in s.scalars(select(Approval)))
        assert s.get(Job, jid).status == "awaiting_approval"


def test_object_names_never_stored(w):
    jid = job_id(create_job(w))
    pl = discovery_payload()
    pl["inventory"]["objects"] = ["secret-client-list.xlsx", "payroll-2025.csv"]
    pl["inventory"]["names"] = ["x/y/z.pdf"]
    pl["stages"][0]["detail"] = "ok"
    run_discovery(w, jid, pl)
    with db.session_factory()() as s:
        j = s.get(Job, jid)
        blob = (j.discovery_json or "") + (j.plan_json or "")
        assert "secret-client-list" not in blob and "payroll" not in blob and "z.pdf" not in blob


def test_agent_auth_and_isolation(w):
    assert w["agent"].post("/agent/v1/poll", json={}).status_code == 401
    assert w["agent"].post("/agent/v1/poll", json={}, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert new_client(w["app"]).post("/agent/v1/register", json={"token": "bogus"}).status_code == 401
    jid = job_id(create_job(w))
    # a different (second) agent cannot touch this job
    r = w["admin"].post("/admin/agents", name="berlin-agent")
    tok = re.search(r'<pre id="tok">([^<]+)</pre>', r.text).group(1)
    other = new_client(w["app"])
    key2 = other.post("/agent/v1/register", json={"token": tok, "profiles": []}).json()["agent_key"]
    r = other.post(f"/agent/v1/jobs/{jid}/discovery", json=discovery_payload(), headers={"Authorization": f"Bearer {key2}"})
    assert r.status_code == 404


def test_registration_token_single_use(w):
    r = w["admin"].post("/admin/agents", name="third")
    tok = re.search(r'<pre id="tok">([^<]+)</pre>', r.text).group(1)
    c = new_client(w["app"])
    assert c.post("/agent/v1/register", json={"token": tok, "profiles": []}).status_code == 200
    assert c.post("/agent/v1/register", json={"token": tok, "profiles": []}).status_code == 401


def test_revoked_agent_is_locked_out_and_jobs_cancelled(w):
    jid = job_id(create_job(w))
    with db.session_factory()() as s:
        from smt.models import Agent
        aid = s.scalars(select(Agent)).first().id
    assert w["admin"].post(f"/admin/agents/{aid}/revoke").status_code == 303
    assert w["agent"].post("/agent/v1/poll", json={}, headers=H(w)).status_code == 401
    with db.session_factory()() as s:
        assert s.get(Job, jid).status == "cancelled"


def test_cancel_running_migration_signals_agent(w):
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    approve(w, jid, "appr")
    w["eng"].post(f"/jobs/{jid}/start")
    w["agent"].post("/agent/v1/poll", json={}, headers=H(w))
    assert w["eng"].post(f"/jobs/{jid}/cancel").status_code == 303
    r = w["agent"].post(f"/agent/v1/jobs/{jid}/progress", json={"bytes_done": 5}, headers=H(w))
    assert r.json()["cancel"] is True


def test_stalled_lease_is_reclaimed(w):
    from datetime import timedelta
    jid = job_id(create_job(w))
    run_discovery(w, jid)
    approve(w, jid, "appr")
    w["eng"].post(f"/jobs/{jid}/start")
    w["agent"].post("/agent/v1/poll", json={}, headers=H(w))
    with db.session_factory()() as s:
        s.get(Job, jid).lease_expires = utcnow() - timedelta(minutes=1)
        s.commit()
    w["agent"].post("/agent/v1/poll", json={}, headers=H(w))
    with db.session_factory()() as s:
        assert s.get(Job, jid).status == "stalled"
