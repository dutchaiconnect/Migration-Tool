"""Login, enrolment, password reset, account and role-aware dashboard."""
from __future__ import annotations

import segno
from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import jobs as jobsvc
from . import users as usersvc
from .audit import record, Actor
from .config import get_settings
from .db import get_db
from .deps import (Auth, TooManyRequests, check_csrf, client_ip, get_auth, pre_csrf_check, rate_limit,
                   require_auth)
from .models import (ROLE_ADMIN, ROLE_APPROVER, ROLE_ENGINEER, AuditEvent, Job, User)
from .security import totp_uri
from .users import ServiceError
from .web import redirect, render, secure_cookie_kwargs

router = APIRouter()

GENERIC_LOGIN_ERROR = "Sign-in failed. Check your details and try again."


def _qr(secret: str, email: str) -> str:
    return segno.make(totp_uri(secret, email), error="m").svg_data_uri(scale=5, border=2)


@router.get("/")
def root(request: Request, db: Session = Depends(get_db)):
    return redirect("/dashboard" if get_auth(request, db) else "/login")


# ------------------------------------------------------------------ login

@router.get("/login")
def login_page(request: Request, db: Session = Depends(get_db)):
    if get_auth(request, db):
        return redirect("/dashboard")
    return render(request, "login.html", step="identify")


@router.post("/login/identify")
def login_identify(request: Request, email: str = Form(""), csrf: str = Form(""), db: Session = Depends(get_db)):
    pre_csrf_check(request, csrf)
    # Always move to step 2 whether or not the account exists, so this form cannot be used to probe for users.
    return render(request, "login.html", step="credentials", email=usersvc.normalize_email(email)[:320])


@router.post("/login")
def login_submit(request: Request, email: str = Form(""), password: str = Form(""), code: str = Form(""),
                 csrf: str = Form(""), db: Session = Depends(get_db)):
    pre_csrf_check(request, csrf)
    ip = client_ip(request)
    try:
        rate_limit(request, "login", 20, 300)
    except TooManyRequests:
        return render(request, "login.html", status=429, step="credentials", email=email[:320],
                      error="Too many attempts. Wait a few minutes and try again.")
    res = usersvc.authenticate(db, email, password, code, ip, request.headers.get("user-agent"))
    if res is None:
        return render(request, "login.html", status=401, step="credentials", email=email[:320],
                      error=GENERIC_LOGIN_ERROR)
    raw, _user = res
    resp = redirect("/dashboard")
    s = get_settings()
    resp.set_cookie(s.session_cookie_name, raw, max_age=s.session_absolute_hours * 3600, **secure_cookie_kwargs())
    resp.delete_cookie(s.pre_cookie_name, path="/")
    return resp


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), auth: Auth = Depends(require_auth), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    usersvc.logout(db, auth, client_ip(request))
    resp = redirect("/login", "logged_out")
    resp.delete_cookie(get_settings().session_cookie_name, path="/")
    return resp


# ------------------------------------------------------------------ invite / re-enrol

def _enroll_mfa_page(request: Request, db: Session, token: str, error: str | None = None, status: int = 200):
    pending = usersvc.pending_enrollment(db, token)
    if pending is None:
        return None
    user, secret = pending
    return render(request, "enroll_mfa.html", status=status, token=token, user=user, secret=secret,
                  qr=_qr(secret, user.email), error=error)


@router.get("/invite/{token}")
def invite_page(token: str, request: Request, db: Session = Depends(get_db)):
    inv = usersvc.lookup_token(db, token, ("invite", "reenroll"))
    if inv is None:
        return render(request, "link_invalid.html", status=404)
    page = _enroll_mfa_page(request, db, token)
    if page is not None:
        return page
    return render(request, "enroll_password.html", token=token, email=inv.email,
                  role=inv.role, reenroll=inv.purpose == "reenroll")


@router.post("/invite/{token}")
def invite_password(token: str, request: Request, password: str = Form(""), confirm: str = Form(""),
                    csrf: str = Form(""), db: Session = Depends(get_db)):
    pre_csrf_check(request, csrf)
    inv = usersvc.lookup_token(db, token, ("invite", "reenroll"))
    if inv is None:
        return render(request, "link_invalid.html", status=404)
    try:
        rate_limit(request, "enroll", 20, 300)
        if password != confirm:
            raise ServiceError("The two passwords do not match.")
        usersvc.begin_enrollment(db, token, password, client_ip(request))
    except TooManyRequests:
        return render(request, "enroll_password.html", status=429, token=token, email=inv.email, role=inv.role,
                      reenroll=inv.purpose == "reenroll", error="Too many attempts. Try again shortly.")
    except ServiceError as e:
        return render(request, "enroll_password.html", status=e.status, token=token, email=inv.email,
                      role=inv.role, reenroll=inv.purpose == "reenroll", error=e.message)
    return _enroll_mfa_page(request, db, token) or render(request, "link_invalid.html", status=404)


@router.post("/invite/{token}/mfa")
def invite_mfa(token: str, request: Request, code: str = Form(""), csrf: str = Form(""),
               db: Session = Depends(get_db)):
    pre_csrf_check(request, csrf)
    try:
        rate_limit(request, "enroll-mfa", 20, 300)
        user, codes = usersvc.complete_enrollment(db, token, code, client_ip(request))
    except TooManyRequests:
        return _enroll_mfa_page(request, db, token, "Too many attempts. Try again shortly.", 429) \
            or render(request, "link_invalid.html", status=404)
    except ServiceError as e:
        return _enroll_mfa_page(request, db, token, e.message, e.status) \
            or render(request, "link_invalid.html", status=404)
    return render(request, "recovery_codes.html", codes=codes, user=user)


# ------------------------------------------------------------------ password reset (admin-issued link)

@router.get("/reset/{token}")
def reset_page(token: str, request: Request, db: Session = Depends(get_db)):
    inv = usersvc.lookup_token(db, token, ("reset",))
    if inv is None:
        return render(request, "link_invalid.html", status=404)
    return render(request, "reset.html", token=token, email=inv.email)


@router.post("/reset/{token}")
def reset_submit(token: str, request: Request, password: str = Form(""), confirm: str = Form(""),
                 code: str = Form(""), csrf: str = Form(""), db: Session = Depends(get_db)):
    pre_csrf_check(request, csrf)
    inv = usersvc.lookup_token(db, token, ("reset",))
    if inv is None:
        return render(request, "link_invalid.html", status=404)
    try:
        rate_limit(request, "reset", 20, 300)
        if password != confirm:
            raise ServiceError("The two passwords do not match.")
        usersvc.complete_reset(db, token, password, code, client_ip(request))
    except TooManyRequests:
        return render(request, "reset.html", status=429, token=token, email=inv.email, error="Too many attempts.")
    except ServiceError as e:
        return render(request, "reset.html", status=e.status, token=token, email=inv.email, error=e.message)
    return redirect("/login", "password_reset")


# ------------------------------------------------------------------ account

@router.get("/account")
def account(request: Request, auth: Auth = Depends(require_auth), db: Session = Depends(get_db)):
    return render(request, "account.html", auth, sessions=usersvc.my_sessions(db, auth.user.id))


@router.post("/account/password")
def account_password(request: Request, current: str = Form(""), new: str = Form(""), confirm: str = Form(""),
                     code: str = Form(""), csrf: str = Form(""), auth: Auth = Depends(require_auth),
                     db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        if new != confirm:
            raise ServiceError("The two passwords do not match.")
        usersvc.change_password(db, auth, current, new, code, client_ip(request))
    except ServiceError as e:
        return render(request, "account.html", auth, status=e.status, error=e.message,
                      sessions=usersvc.my_sessions(db, auth.user.id))
    return redirect("/account", "password_changed")


@router.post("/account/sessions/{prefix}/revoke")
def account_revoke(prefix: str, request: Request, csrf: str = Form(""), auth: Auth = Depends(require_auth),
                   db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        usersvc.revoke_my_session(db, auth, prefix, client_ip(request))
    except ServiceError as e:
        return render(request, "account.html", auth, status=e.status, error=e.message,
                      sessions=usersvc.my_sessions(db, auth.user.id))
    return redirect("/account", "session_revoked")


# ------------------------------------------------------------------ dashboard

@router.get("/dashboard")
def dashboard(request: Request, auth: Auth = Depends(require_auth), db: Session = Depends(get_db)):
    all_jobs = jobsvc.list_jobs(db, auth, 100)
    agents = jobsvc.list_agents(db, auth.tenant_id)
    online = [a for a in agents if jobsvc.agent_online(a)]
    ctx: dict = {"agents_online": len(online), "agents_total": len([a for a in agents if a.status == "active"])}
    if auth.role == ROLE_ENGINEER:
        ctx["jobs"] = all_jobs[:10]
        ctx["running"] = [j for j in all_jobs if j.status in jobsvc.ACTIVE_DISCOVERY + jobsvc.ACTIVE_MIGRATION]
        ctx["ready"] = [j for j in all_jobs if j.status == "approved"]
    elif auth.role == ROLE_APPROVER:
        ctx["queue"] = [j for j in all_jobs if j.status == "awaiting_approval"]
        ctx["recent"] = [j for j in all_jobs if j.status not in ("awaiting_approval",)][:8]
    else:
        ctx["jobs"] = all_jobs[:8]
        ctx["user_counts"] = dict(db.execute(select(User.status, func.count()).where(
            User.tenant_id == auth.tenant_id).group_by(User.status)).all())
        ctx["pending_admin"] = len(usersvc.pending_admin_approvals(db, auth.tenant_id))
        ctx["events"] = list(db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == auth.tenant_id)
                                        .order_by(AuditEvent.seq.desc()).limit(8)))
    return render(request, "dashboard.html", auth, **ctx)
