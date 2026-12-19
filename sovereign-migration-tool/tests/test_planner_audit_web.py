import re

import pytest
from sqlalchemy import text

from smt import db, planner
from smt.audit import verify_chain
from smt.config import get_settings

from helpers import make_admin, make_user

BASE = {"source": {"region": "westeurope"},
        "inventory": {"object_count": 1000, "total_bytes": 10 * 1024 ** 3, "largest_object_bytes": 1024 ** 3,
                      "small_object_count": 10, "flags": {}},
        "handshake": {"ok": True, "throughput_mbps": 100.0}}


def sev(findings):
    return {f["id"]: f["severity"] for f in findings}


def test_estimate_formula(env):
    s = get_settings()
    e = planner.estimate(BASE, s)
    expected = (10 * 1024 ** 3 * 8) / (100 * 1e6 * 0.7) + 1000 / (8 * 10)
    assert abs(e["seconds"] - expected) < 2
    assert "uncalibrated" in e["confidence"]


def test_findings_and_score(env):
    s = get_settings()
    assert planner.classify(BASE, s) == [] and planner.score([]) == 100
    bad = {**BASE, "inventory": {**BASE["inventory"], "flags": {"key_too_long": 1}}}
    f = planner.classify(bad, s)
    assert sev(f)["key_too_long"] == "blocker" and planner.score(f) == 0
    hs = {**BASE, "handshake": {"ok": False, "detail": "x"}}
    assert sev(planner.classify(hs, s))["handshake_failed"] == "blocker"
    slow = {**BASE, "handshake": {"ok": True, "throughput_mbps": 2.0}}
    assert sev(planner.classify(slow, s))["low_bandwidth"] == "warning"
    us = {**BASE, "source": {"region": "eastus"}}
    assert sev(planner.classify(us, s))["source_not_eu"] == "blocker"
    huge = {**BASE, "inventory": {**BASE["inventory"], "largest_object_bytes": 6 * 1024 ** 4}}
    assert sev(planner.classify(huge, s))["object_too_large"] == "blocker"


def test_audit_chain_and_tamper_resistance(app, clock):
    admin = make_admin(app, clock)
    make_user(app, admin, clock, "eng@acme.eu", "engineer")
    with db.session_factory()() as s:
        res = verify_chain(s)
        assert res["ok"] and res["count"] > 10
    for stmt in ("UPDATE audit_events SET outcome='success' WHERE seq=1", "DELETE FROM audit_events WHERE seq=1"):
        with db.session_factory()() as s:
            with pytest.raises(Exception):
                s.execute(text(stmt))
                s.commit()
    r = admin.c.get("/audit?verify=1")
    assert "Chain verified" in r.text


def test_audit_chain_detects_tampering_if_triggers_bypassed(app, clock):
    admin = make_admin(app, clock)
    with db.session_factory()() as s:
        s.execute(text("DROP TRIGGER IF EXISTS audit_no_update"))
        s.execute(text("UPDATE audit_events SET action='tampered' WHERE seq=2"))
        s.commit()
        res = verify_chain(s)
    assert not res["ok"] and res["bad_seq"] == 2


def test_audit_never_contains_secrets(app, clock):
    admin = make_admin(app, clock)
    with db.session_factory()() as s:
        rows = " ".join(str(r) for r in s.execute(text("SELECT detail, actor_label FROM audit_events")).all())
    assert "correct horse" not in rows and admin.secret not in rows


def test_security_headers_and_no_inline_code(app, clock):
    admin = make_admin(app, clock)
    r = admin.c.get("/dashboard")
    h = r.headers
    assert "default-src 'self'" in h["content-security-policy"] and "unsafe-inline" not in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff" and h["cache-control"] == "no-store"
    assert h["x-frame-options"] == "DENY"
    pages = ["/dashboard", "/jobs", "/jobs/new", "/audit", "/account", "/admin/users", "/admin/approvals",
             "/admin/agents", "/admin/sovereignty", "/login"]
    for p in pages:
        html = admin.c.get(p).text
        assert not re.search(r"\sstyle=", html), p
        assert not re.search(r"\son[a-z]+=", html), p
        assert "<script>" not in html and not re.search(r"https?://(?!testserver)", re.sub(r"<pre.*?</pre>", "", html, flags=re.S)), p


def test_no_external_assets_anywhere(env):
    from pathlib import Path
    root = Path(__file__).parent.parent / "control_plane" / "smt"
    for f in list(root.glob("templates/*.html")) + list(root.glob("static/*")):
        t = f.read_text()
        assert not re.search(r'(src|href)="https?://', t), f
        assert "@import" not in t and "googleapis" not in t, f


def test_hsts_only_over_secure_config(env, monkeypatch):
    from fastapi.testclient import TestClient
    from smt import config
    monkeypatch.setenv("SMT_COOKIE_SECURE", "true")
    config.reset_settings_cache()
    from smt.main import create_app
    with TestClient(create_app(), base_url="https://testserver") as c:
        r = c.get("/login")
        assert "max-age=" in r.headers["strict-transport-security"]
        assert "__Host-smt-pre" in r.headers["set-cookie"] and "Secure" in r.headers["set-cookie"]
