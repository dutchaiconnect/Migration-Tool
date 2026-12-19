"""Tenant admin portal: users, MFA-reset approvals, agents, audit, sovereignty settings."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import jobs as jobsvc
from . import users as usersvc
from .audit import parse_detail, verify_chain
from .config import get_settings
from .db import get_db
from .deps import Auth, check_csrf, client_ip, require_role
from .models import ROLE_ADMIN, ROLE_APPROVER, ROLES, AuditEvent
from .security import public_key_fingerprint, public_key_pem
from .users import ServiceError
from .web import link, redirect, render

router = APIRouter()
admin_only = require_role(ROLE_ADMIN)
audit_roles = require_role(ROLE_ADMIN, ROLE_APPROVER)
PAGE = 50


def _users_page(request, auth, db, status=200, **ctx):
    return render(request, "admin_users.html", auth, status=status, users=usersvc.list_users(db, auth.tenant_id),
                  roles=ROLES, **ctx)


# ------------------------------------------------------------------ users

@router.get("/admin/users")
def users_list(request: Request, auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    return _users_page(request, auth, db)


@router.post("/admin/users/invite")
def users_invite(request: Request, email: str = Form(""), name: str = Form(""), role: str = Form(""),
                 csrf: str = Form(""), auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        user, raw = usersvc.invite_user(db, auth, email, name, role, client_ip(request))
    except ServiceError as e:
        return _users_page(request, auth, db, e.status, error=e.message)
    return render(request, "link_issued.html", auth, title="Invitation created", user=user,
                  url=link(f"/invite/{raw}"), hours=get_settings().invite_ttl_hours,
                  note="Send this link to the person through a channel you trust. It works once.")


@router.get("/admin/users/{user_id}")
def user_detail(user_id: str, request: Request, auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    try:
        user = usersvc.get_user(db, auth.tenant_id, user_id)
    except ServiceError as e:
        return render(request, "error.html", auth, status=e.status, message=e.message)
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.target_id == user.id)
                             .order_by(AuditEvent.seq.desc()).limit(15)))
    return render(request, "admin_user.html", auth, u=user, roles=ROLES, events=events,
                  sessions=usersvc.my_sessions(db, user.id))


def _user_action(request, auth, db, user_id, fn, flash):
    try:
        fn()
    except ServiceError as e:
        try:
            user = usersvc.get_user(db, auth.tenant_id, user_id)
        except ServiceError:
            return render(request, "error.html", auth, status=e.status, message=e.message)
        return render(request, "admin_user.html", auth, status=e.status, u=user, roles=ROLES, events=[],
                      sessions=usersvc.my_sessions(db, user.id), error=e.message)
    return redirect(f"/admin/users/{user_id}", flash)


@router.post("/admin/users/{user_id}/role")
def user_role(user_id: str, request: Request, role: str = Form(""), csrf: str = Form(""),
              auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _user_action(request, auth, db, user_id,
                        lambda: usersvc.set_role(db, auth, user_id, role, client_ip(request)), "role_changed")


@router.post("/admin/users/{user_id}/deactivate")
def user_deactivate(user_id: str, request: Request, csrf: str = Form(""),
                    auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _user_action(request, auth, db, user_id,
                        lambda: usersvc.deactivate_user(db, auth, user_id, client_ip(request)), "user_deactivated")


@router.post("/admin/users/{user_id}/reactivate")
def user_reactivate(user_id: str, request: Request, csrf: str = Form(""),
                    auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _user_action(request, auth, db, user_id,
                        lambda: usersvc.reactivate_user(db, auth, user_id, client_ip(request)), "user_reactivated")


@router.post("/admin/users/{user_id}/revoke-sessions")
def user_revoke_sessions(user_id: str, request: Request, csrf: str = Form(""),
                         auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _user_action(request, auth, db, user_id,
                        lambda: usersvc.admin_revoke_sessions(db, auth, user_id, client_ip(request)), "sessions_revoked")


@router.post("/admin/users/{user_id}/invite-link")
def user_invite_link(user_id: str, request: Request, csrf: str = Form(""),
                     auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        user = usersvc.get_user(db, auth.tenant_id, user_id)
        raw = usersvc.create_invite_link(db, auth, user_id, client_ip(request))
    except ServiceError as e:
        return render(request, "error.html", auth, status=e.status, message=e.message)
    return render(request, "link_issued.html", auth, title="New invitation link", user=user,
                  url=link(f"/invite/{raw}"), hours=get_settings().invite_ttl_hours,
                  note="Earlier links for this person no longer work.")


@router.post("/admin/users/{user_id}/reset-link")
def user_reset_link(user_id: str, request: Request, csrf: str = Form(""),
                    auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        user = usersvc.get_user(db, auth.tenant_id, user_id)
        raw = usersvc.create_reset_link(db, auth, user_id, client_ip(request))
    except ServiceError as e:
        return render(request, "error.html", auth, status=e.status, message=e.message)
    return render(request, "link_issued.html", auth, title="Password reset link", user=user,
                  url=link(f"/reset/{raw}"), hours=get_settings().reset_ttl_hours,
                  note="The person also needs their authenticator app to use this link.")


@router.post("/admin/users/{user_id}/mfa-reset")
def user_mfa_reset(user_id: str, request: Request, reason: str = Form(""), csrf: str = Form(""),
                   auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    return _user_action(request, auth, db, user_id,
                        lambda: usersvc.request_mfa_reset(db, auth, user_id, reason, client_ip(request)),
                        "mfa_requested")


# ------------------------------------------------------------------ second-admin approvals

@router.get("/admin/approvals")
def approvals(request: Request, auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    return render(request, "admin_approvals.html", auth, items=usersvc.pending_admin_approvals(db, auth.tenant_id))


@router.post("/admin/approvals/{approval_id}")
def approvals_decide(approval_id: str, request: Request, decision: str = Form(""), csrf: str = Form(""),
                     auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        raw = usersvc.decide_admin_approval(db, auth, approval_id, decision == "approve", client_ip(request))
    except ServiceError as e:
        return render(request, "admin_approvals.html", auth, status=e.status, error=e.message,
                      items=usersvc.pending_admin_approvals(db, auth.tenant_id))
    if raw:
        return render(request, "link_issued.html", auth, title="MFA reset approved", user=None,
                      url=link(f"/invite/{raw}"), hours=get_settings().invite_ttl_hours,
                      note="The user's password and authenticator were wiped. Send them this re-enrolment link.")
    return redirect("/admin/approvals", "mfa_rejected")


# ------------------------------------------------------------------ agents

def _agents_page(request, auth, db, status=200, **ctx):
    return render(request, "admin_agents.html", auth, status=status, agents=jobsvc.list_agents(db, auth.tenant_id),
                  online=jobsvc.agent_online, profiles=jobsvc.agent_profiles,
                  fingerprint=public_key_fingerprint(), **ctx)


@router.get("/admin/agents")
def agents(request: Request, auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    return _agents_page(request, auth, db)


@router.post("/admin/agents")
def agents_create(request: Request, name: str = Form(""), csrf: str = Form(""),
                  auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        agent, raw = jobsvc.create_agent(db, auth, name, client_ip(request))
    except ServiceError as e:
        return _agents_page(request, auth, db, e.status, error=e.message)
    return render(request, "agent_token.html", auth, agent=agent, token=raw, base_url=get_settings().base_url,
                  fingerprint=public_key_fingerprint(), hours=get_settings().registration_ttl_hours)


@router.post("/admin/agents/{agent_id}/revoke")
def agents_revoke(agent_id: str, request: Request, csrf: str = Form(""),
                  auth: Auth = Depends(admin_only), db: Session = Depends(get_db)):
    check_csrf(auth, csrf)
    try:
        jobsvc.revoke_agent(db, auth, agent_id, client_ip(request))
    except ServiceError as e:
        return _agents_page(request, auth, db, e.status, error=e.message)
    return redirect("/admin/agents", "agent_revoked")


# ------------------------------------------------------------------ audit

@router.get("/audit")
def audit(request: Request, page: int = 0, action: str = "", verify: int = 0,
          auth: Auth = Depends(audit_roles), db: Session = Depends(get_db)):
    page = max(page, 0)
    q = select(AuditEvent).where(AuditEvent.tenant_id == auth.tenant_id)
    if action:
        q = q.where(AuditEvent.action == action[:64])
    events = list(db.scalars(q.order_by(AuditEvent.seq.desc()).offset(page * PAGE).limit(PAGE + 1)))
    actions = sorted(set(db.scalars(select(AuditEvent.action).distinct())))
    chain = verify_chain(db) if verify else None
    return render(request, "audit.html", auth, events=events[:PAGE], more=len(events) > PAGE, page=page,
                  action=action, actions=actions, chain=chain, detail=parse_detail)


# ------------------------------------------------------------------ sovereignty settings

@router.get("/admin/sovereignty")
def sovereignty(request: Request, auth: Auth = Depends(admin_only)):
    return render(request, "admin_sovereignty.html", auth, fingerprint=public_key_fingerprint(),
                  public_key=public_key_pem())
