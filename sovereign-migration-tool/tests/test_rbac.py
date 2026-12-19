import re

import pytest
from sqlalchemy import select

from smt import db
from smt.models import Job, User

from helpers import make_admin, make_user, new_client

ADMIN_PAGES = ["/admin/users", "/admin/approvals", "/admin/agents", "/admin/sovereignty"]


@pytest.fixture
def team(app, clock):
    admin = make_admin(app, clock)
    eng = make_user(app, admin, clock, "eng@acme.eu", "engineer")
    eng2 = make_user(app, admin, clock, "eng2@acme.eu", "engineer")
    appr = make_user(app, admin, clock, "appr@acme.eu", "approver")
    return admin, eng, eng2, appr


def test_unauthenticated_everything_redirects(app, clock):
    make_admin(app, clock)
    c = new_client(app)
    for path in ["/dashboard", "/jobs", "/jobs/new", "/audit", "/account"] + ADMIN_PAGES:
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), path


def test_admin_pages_forbidden_for_non_admins(team):
    admin, eng, eng2, appr = team
    for who in (eng, appr):
        for path in ADMIN_PAGES:
            assert who.c.get(path).status_code == 403, (who.email, path)
    for path in ADMIN_PAGES:
        assert admin.c.get(path).status_code == 200, path


def test_audit_visible_to_admin_and_approver_only(team):
    admin, eng, _, appr = team
    assert admin.c.get("/audit").status_code == 200
    assert appr.c.get("/audit").status_code == 200
    assert eng.c.get("/audit").status_code == 403


def test_only_engineers_create_jobs(team):
    admin, eng, _, appr = team
    assert eng.c.get("/jobs/new").status_code == 200
    assert admin.c.get("/jobs/new").status_code == 403
    assert appr.c.get("/jobs/new").status_code == 403


def test_role_specific_navigation_and_dashboards(team):
    admin, eng, _, appr = team
    a, e, p = (x.c.get("/dashboard").text for x in (admin, eng, appr))
    assert "active users" in a and "/admin/users" in a
    assert "New migration job" in e and "/admin/users" not in e
    assert "awaiting your approval" in p and "/admin/users" not in p and "New migration job" not in p


def test_non_admin_cannot_post_admin_actions(team):
    admin, eng, _, appr = team
    for who in (eng, appr):
        r = who.post("/admin/users/invite", email="z@acme.eu", name="z", role="admin")
        assert r.status_code == 403
        r = who.post("/admin/agents", name="sneaky-agent")
        assert r.status_code == 403
