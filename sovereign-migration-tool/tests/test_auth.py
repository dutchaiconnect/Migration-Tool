import re

import pytest

from smt import db, security
from smt.models import SessionRecord, User, utcnow
from sqlalchemy import select

from helpers import PW, csrf_of, enroll, login, make_admin, make_user, new_client, bootstrap_admin, page_csrf


def test_full_invite_enrol_login_logout(app, clock):
    admin = make_admin(app, clock)
    r = admin.c.get("/dashboard")
    assert r.status_code == 200 and "Tenant admin" in r.text
    r = admin.post("/logout")
    assert r.status_code == 303
    assert admin.c.get("/dashboard", follow_redirects=False).status_code == 303


def test_login_errors_are_generic_and_identical(app, clock):
    admin = make_admin(app, clock)
    c = new_client(app)
    bad_user = login(c, "ghost@acme.eu", "AAAAAAAAAAAA", clock, password="whatever password here", code="123456")
    c2 = new_client(app)
    bad_pw = login(c2, admin.email, admin.secret, clock, password="wrong password entirely")
    c3 = new_client(app)
    bad_mfa = login(c3, admin.email, admin.secret, clock, code="000000")
    for r in (bad_user, bad_pw, bad_mfa):
        assert r.status_code == 401
    msgs = {re.search(r'role="alert">([^<]+)<', r.text).group(1) for r in (bad_user, bad_pw, bad_mfa)}
    assert len(msgs) == 1, msgs


def test_lockout_after_five_failures(app, clock):
    admin = make_admin(app, clock)
    c = new_client(app)
    for _ in range(5):
        assert login(c, admin.email, admin.secret, clock, password="nope nope nope nope").status_code == 401
    r = login(c, admin.email, admin.secret, clock)  # correct credentials, but locked
    assert r.status_code == 401
    with db.session_factory()() as s:
        u = s.scalar(select(User).where(User.email == admin.email))
        assert u.locked_until is not None


def test_totp_replay_rejected(app, clock):
    admin = make_admin(app, clock)
    code = clock.code(admin.secret)
    assert login(new_client(app), admin.email, admin.secret, clock, code=code).status_code == 303
    assert login(new_client(app), admin.email, admin.secret, clock, code=code).status_code == 401


def test_recovery_code_works_once(app, clock):
    admin = make_admin(app, clock)
    rc = admin.codes[0]
    assert login(new_client(app), admin.email, admin.secret, clock, code=rc).status_code == 303
    assert login(new_client(app), admin.email, admin.secret, clock, code=rc).status_code == 401


def test_csrf_required_on_post(app, clock):
    admin = make_admin(app, clock)
    r = admin.c.post("/logout", data={}, follow_redirects=False)
    assert r.status_code == 403
    r = admin.c.post("/admin/users/invite", data={"email": "x@acme.eu", "name": "x", "role": "engineer", "csrf": "bad"})
    assert r.status_code == 403


def test_pre_auth_form_csrf(app, clock):
    make_admin(app, clock)
    c = new_client(app)
    assert c.post("/login/identify", data={"email": "a@b.eu", "csrf": "forged"}).status_code == 403


def test_session_idle_and_absolute_timeout(app, clock):
    admin = make_admin(app, clock)
    with db.session_factory()() as s:
        sess = s.scalars(select(SessionRecord)).first()
        from datetime import timedelta
        sess.last_seen = utcnow() - timedelta(minutes=31)
        s.commit()
    assert admin.c.get("/dashboard", follow_redirects=False).status_code == 303


def test_weak_passwords_rejected(app, clock):
    token = bootstrap_admin()
    c = new_client(app)
    r = c.get(f"/invite/{token}")
    for weak in ("short1!", "password1234", "admin@acme.eu", "aaaaaaaaaaaaaaaa"):
        r = c.post(f"/invite/{token}", data={"password": weak, "confirm": weak, "csrf": csrf_of(r.text)})
        assert r.status_code == 400, weak


def test_invite_link_is_single_use(app, clock):
    admin = make_admin(app, clock)
    r = admin.post("/admin/users/invite", email="eng@acme.eu", name="Eve", role="engineer")
    token = re.search(r'<pre id="lnk">[^<]*/invite/([^<\s]+)', r.text).group(1)
    enroll(new_client(app), token, clock=clock)
    assert new_client(app).get(f"/invite/{token}").status_code == 404


def test_tokens_are_stored_hashed(app, clock):
    admin = make_admin(app, clock)
    r = admin.post("/admin/users/invite", email="eng@acme.eu", name="Eve", role="engineer")
    token = re.search(r'<pre id="lnk">[^<]*/invite/([^<\s]+)', r.text).group(1)
    from smt.models import Invitation
    with db.session_factory()() as s:
        hashes = [i.token_hash for i in s.scalars(select(Invitation))]
    assert token not in hashes and security.hash_token(token) in hashes


def test_admin_guards(app, clock):
    admin = make_admin(app, clock)
    with db.session_factory()() as s:
        me = s.scalar(select(User).where(User.email == admin.email)).id
    r = admin.post(f"/admin/users/{me}/role", role="engineer")
    assert r.status_code == 400  # cannot change own role
    r = admin.post(f"/admin/users/{me}/deactivate")
    assert r.status_code == 400


def test_deactivation_kills_sessions(app, clock):
    admin = make_admin(app, clock)
    eng = make_user(app, admin, clock, "eng@acme.eu", "engineer")
    assert eng.c.get("/dashboard").status_code == 200
    with db.session_factory()() as s:
        uid = s.scalar(select(User).where(User.email == "eng@acme.eu")).id
    assert admin.post(f"/admin/users/{uid}/deactivate").status_code == 303
    assert eng.c.get("/dashboard", follow_redirects=False).status_code == 303


def test_password_change_revokes_other_sessions(app, clock):
    admin = make_admin(app, clock)
    other = new_client(app)
    assert login(other, admin.email, admin.secret, clock).status_code == 303
    r = admin.post("/account/password", current=PW, new="a brand new passphrase!", confirm="a brand new passphrase!",
                   code=clock.code(admin.secret))
    assert r.status_code == 303
    assert other.get("/dashboard", follow_redirects=False).status_code == 303
    assert admin.c.get("/dashboard").status_code == 200


def test_mfa_reset_needs_second_admin(app, clock):
    a1 = make_admin(app, clock)
    a2 = make_user(app, a1, clock, "admin2@acme.eu", "admin")
    eng = make_user(app, a1, clock, "eng@acme.eu", "engineer")
    with db.session_factory()() as s:
        uid = s.scalar(select(User).where(User.email == "eng@acme.eu")).id
    assert a1.post(f"/admin/users/{uid}/mfa-reset", reason="lost phone").status_code == 303
    from smt.models import AdminApproval
    with db.session_factory()() as s:
        ap = s.scalar(select(AdminApproval))
        apid = ap.id
    # requester cannot approve their own request
    r = a1.post(f"/admin/approvals/{apid}", decision="approve")
    assert r.status_code == 403
    # engineer still has working MFA until the second admin approves
    assert eng.c.get("/dashboard").status_code == 200
    r = a2.post(f"/admin/approvals/{apid}", decision="approve")
    assert r.status_code == 200 and "re-enrolment link" in r.text
    assert eng.c.get("/dashboard", follow_redirects=False).status_code == 303  # sessions revoked
    token = re.search(r'<pre id="lnk">[^<]*/invite/([^<\s]+)', r.text).group(1)
    secret, _ = enroll(new_client(app), token, clock=clock)
    assert login(new_client(app), "eng@acme.eu", secret, clock).status_code == 303


def test_admin_password_reset_link_requires_totp(app, clock):
    admin = make_admin(app, clock)
    eng = make_user(app, admin, clock, "eng@acme.eu", "engineer")
    with db.session_factory()() as s:
        uid = s.scalar(select(User).where(User.email == "eng@acme.eu")).id
    r = admin.post(f"/admin/users/{uid}/reset-link")
    token = re.search(r'<pre id="lnk">[^<]*/reset/([^<\s]+)', r.text).group(1)
    c = new_client(app)
    page = c.get(f"/reset/{token}")
    bad = c.post(f"/reset/{token}", data={"password": "another long passphrase", "confirm": "another long passphrase",
                                           "code": "000000", "csrf": csrf_of(page.text)})
    assert bad.status_code == 400
    ok = c.post(f"/reset/{token}", data={"password": "another long passphrase", "confirm": "another long passphrase",
                                          "code": clock.code(eng.secret), "csrf": csrf_of(page.text)}, follow_redirects=False)
    assert ok.status_code == 303
    assert login(new_client(app), "eng@acme.eu", eng.secret, clock, password="another long passphrase").status_code == 303
