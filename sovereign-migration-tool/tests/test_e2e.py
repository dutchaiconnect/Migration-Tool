"""End to end: real HTTP server, real agent code, real rclone (local backend standing in for Azure and OVH)."""
import filecmp
import os
import re
import shutil
import socket
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from sqlalchemy import select, text

from smt import config, db
from smt.models import Job
from smt.security import public_key_fingerprint
from smt_agent import config as acfg
from smt_agent.client import ClientError, ControlPlane
from smt_agent.main import run_loop

from helpers import PW, make_admin, make_user, new_client

RCLONE = shutil.which("rclone") or str(Path(sys.executable).parent / "rclone")
pytestmark = pytest.mark.skipif(not os.path.exists(RCLONE), reason="rclone not installed")


class LiveClient(httpx.Client):
    URL = ""

    def __init__(self, app=None, base_url=None):
        super().__init__(base_url=LiveClient.URL, follow_redirects=False)
        self.app = None


@pytest.fixture
def live(env, monkeypatch, clock):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    LiveClient.URL = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("SMT_BASE_URL", LiveClient.URL)
    config.reset_settings_cache()
    from smt.main import create_app
    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.1)
    assert server.started
    yield LiveClient(None)
    server.should_exit = True
    t.join(timeout=10)


@pytest.fixture
def stores(tmp_path):
    src, dst = tmp_path / "azure", tmp_path / "ovh"
    (src / "invoices" / "sub").mkdir(parents=True)
    (src / "invoices" / "deep" / "x").mkdir(parents=True)
    (dst / "invoices-eu").mkdir(parents=True)
    (src / "invoices" / "a.txt").write_text("alpha\n")
    (src / "invoices" / "sub" / "b.txt").write_text("bravo-confidential\n")
    (src / "invoices" / "deep" / "x" / "c.bin").write_bytes(os.urandom(2 * 1024 * 1024))
    return src, dst


def agent_cfg(tmp_path, live, src, dst):
    y = tmp_path / "agent.yaml"
    y.write_text(f"""
control_plane_url: {LiveClient.URL}
state_file: {tmp_path}/agent-state.json
allow_local_profiles: true
rclone_path: {RCLONE}
poll_seconds: 0.1
profiles:
  - {{name: azure-demo, type: local, root: {src}, region: westeurope}}
  - {{name: ovh-demo, type: local, root: {dst}, region: gra}}
""")
    return acfg.load(y)


def job_page_status(client, jid):
    m = re.search(r'class="badge[^"]*">([^<]+)</span></div>\s*<p class="mute small">', client.get(f"/jobs/{jid}").text)
    return m.group(1) if m else None


def test_full_migration_with_real_rclone(live, stores, tmp_path, clock):
    src, dst = stores
    admin = make_admin(live, clock)
    eng = make_user(live, admin, clock, "eng@acme.eu", "engineer")
    appr = make_user(live, admin, clock, "appr@acme.eu", "approver")

    # --- agent registration, with a pinned control-plane key
    r = admin.post("/admin/agents", name="demo-agent")
    token = re.search(r'<pre id="tok">([^<]+)</pre>', r.text).group(1)
    cfg = agent_cfg(tmp_path, live, src, dst)
    with pytest.raises(ClientError, match="fingerprint mismatch"):
        ControlPlane(cfg).register(token, pin="0" * 64)
    # the failed attempt consumed the token (single use) so issue another for the real registration
    token = re.search(r'<pre id="tok">([^<]+)</pre>', admin.post("/admin/agents", name="demo-agent-2").text).group(1)
    cp = ControlPlane(cfg)
    cp.register(token, pin=public_key_fingerprint())
    if os.name != "nt":  # Windows has no Unix permission bits
        assert oct(cfg.state_file.stat().st_mode & 0o777) == "0o600"

    # --- engineer creates a job; the agent runs stages 0-2; the control plane builds the plan
    agent_id = cp.state["agent_id"]
    r = eng.post("/jobs", name="Invoices to OVH", source=f"{agent_id}:azure-demo", source_container="invoices",
                 target=f"{agent_id}:ovh-demo", target_bucket="invoices-eu")
    assert r.status_code == 303, r.text[:300]
    jid = r.headers["location"].split("/jobs/")[1].split("?")[0]
    assert run_loop(cfg, once=True) == 0
    page = eng.c.get(f"/jobs/{jid}").text
    assert "Awaiting approval" in page and "3</div><span class=\"mute\">objects" in page.replace("\n", "")
    with db.session_factory()() as s:
        j = s.get(Job, jid)
        assert j.status == "awaiting_approval"
        blob = (j.discovery_json or "") + (j.plan_json or "")
        assert "bravo" not in blob and "b.txt" not in blob and "c.bin" not in blob  # no object names

    # --- separation of duties, then approval with re-authentication
    code = clock.code(appr.secret)
    r = appr.post(f"/jobs/{jid}/decision", decision="approve", comment="ok", password=PW, code=code)
    assert r.status_code == 303
    assert eng.post(f"/jobs/{jid}/start").status_code == 303

    # --- migration + verification by the agent
    assert run_loop(cfg, once=True) == 0
    with db.session_factory()() as s:
        j = s.get(Job, jid)
        assert j.status == "completed", (j.status, j.failure_reason, j.report_json)
        import json
        rep = json.loads(j.report_json)
        assert rep["verify_differences"] == 0 and rep["verify_matching"] == 3 and rep["objects_copied"] == 3
        assert rep["bytes_copied"] >= 2 * 1024 * 1024
    for rel in ("a.txt", "sub/b.txt", "deep/x/c.bin"):
        assert filecmp.cmp(src / "invoices" / rel, dst / "invoices-eu" / rel, shallow=False), rel
    assert not list((dst / "invoices-eu").rglob(".smt-handshake*")), "handshake object must be cleaned up"
    assert (src / "invoices" / "a.txt").exists(), "source must be untouched"
    assert "Completed" in eng.c.get(f"/jobs/{jid}").text
    with db.session_factory()() as s:
        from smt.audit import verify_chain
        assert verify_chain(s)["ok"]
        trail = [r[0] for r in s.execute(text("SELECT action FROM audit_events WHERE target_id=:j ORDER BY seq"), {"j": jid})]
    for step in ("job_created", "discovery_completed", "job_approved", "migration_started", "migration_completed"):
        assert step in trail, step


def test_agent_refuses_tampered_plan_after_approval(live, stores, tmp_path, clock):
    src, dst = stores
    admin = make_admin(live, clock)
    eng = make_user(live, admin, clock, "eng@acme.eu", "engineer")
    appr = make_user(live, admin, clock, "appr@acme.eu", "approver")
    token = re.search(r'<pre id="tok">([^<]+)</pre>', admin.post("/admin/agents", name="agent-a").text).group(1)
    cfg = agent_cfg(tmp_path, live, src, dst)
    cp = ControlPlane(cfg)
    cp.register(token, pin=public_key_fingerprint())
    aid = cp.state["agent_id"]
    r = eng.post("/jobs", name="Test job", source=f"{aid}:azure-demo", source_container="invoices",
                 target=f"{aid}:ovh-demo", target_bucket="invoices-eu")
    jid = r.headers["location"].split("/jobs/")[1].split("?")[0]
    run_loop(cfg, once=True)
    appr.post(f"/jobs/{jid}/decision", decision="approve", comment="", password=PW, code=clock.code(appr.secret))
    with db.session_factory()() as s:
        real_hash = s.get(Job, jid).plan_hash
    # layer 1: the control plane itself refuses to start a job whose plan no longer matches the approval
    with db.session_factory()() as s:
        s.get(Job, jid).plan_hash = "e" * 64
        s.commit()
    assert eng.post(f"/jobs/{jid}/start").status_code == 400
    with db.session_factory()() as s:
        s.get(Job, jid).plan_hash = real_hash
        s.commit()
    assert eng.post(f"/jobs/{jid}/start").status_code == 303
    # layer 2: an attacker with database access swaps the plan after the job was queued; the agent still refuses
    with db.session_factory()() as s:
        s.get(Job, jid).plan_hash = "f" * 64
        s.commit()
    run_loop(cfg, once=True)
    with db.session_factory()() as s:
        j = s.get(Job, jid)
        assert j.status == "failed" and "refused" in (j.failure_reason or "").lower()
    assert not (dst / "invoices-eu" / "a.txt").exists(), "nothing may be copied when the approval does not match"


def test_missing_target_bucket_fails_discovery_cleanly(live, stores, tmp_path, clock):
    src, dst = stores
    admin = make_admin(live, clock)
    eng = make_user(live, admin, clock, "eng@acme.eu", "engineer")
    token = re.search(r'<pre id="tok">([^<]+)</pre>', admin.post("/admin/agents", name="agent-a").text).group(1)
    cfg = agent_cfg(tmp_path, live, src, dst)
    cp = ControlPlane(cfg)
    cp.register(token, pin=public_key_fingerprint())
    aid = cp.state["agent_id"]
    r = eng.post("/jobs", name="Test job", source=f"{aid}:azure-demo", source_container="invoices",
                 target=f"{aid}:ovh-demo", target_bucket="does-not-exist")
    jid = r.headers["location"].split("/jobs/")[1].split("?")[0]
    run_loop(cfg, once=True)
    with db.session_factory()() as s:
        j = s.get(Job, jid)
        assert j.status == "discovery_failed"
    assert "not found" in eng.c.get(f"/jobs/{jid}").text


def test_agent_refuses_plain_http_to_remote_host(tmp_path):
    y = tmp_path / "a.yaml"
    y.write_text("control_plane_url: http://smt.example.eu\nprofiles: []\n")
    with pytest.raises(ClientError, match="https"):
        ControlPlane(acfg.load(y))
