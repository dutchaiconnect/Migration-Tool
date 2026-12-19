"""Identity services: invitations, enrolment, login, re-authentication, admin actions.

All state changes write an audit event in the same transaction. Failure paths commit
their own audit record before returning so brute-force attempts are always visible.
"""
from __future__ import annotations

import re
from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .audit import Actor, record
from .config import get_settings
from .deps import Auth
from .models import (ROLE_ADMIN, ROLES, AdminApproval, Invitation, RecoveryCode, SessionRecord,
                     Tenant, User, UserRole, utcnow)
from .security import (check_password_policy, decrypt_secret, dummy_hash, encrypt_secret,
                       generate_recovery_codes, hash_password, hash_token, new_token, recovery_hmac,
                       totp_new_secret, totp_verify, verify_password)

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


class ServiceError(Exception):
    """A validation/business-rule error whose message is safe to show to the user."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


# ------------------------------------------------------------------ tokens

def _issue_token(db: Session, user: User, purpose: str, ttl_hours: int, created_by: str) -> str:
    now = utcnow()
    for old in db.scalars(select(Invitation).where(
            Invitation.user_id == user.id, Invitation.purpose == purpose, Invitation.used_at.is_(None))):
        old.used_at = now  # supersede earlier unused links
    raw = new_token()
    db.add(Invitation(tenant_id=user.tenant_id, user_id=user.id, email=user.email, role=user.role or "",
                      purpose=purpose, token_hash=hash_token(raw), created_by=created_by,
                      expires_at=now + timedelta(hours=ttl_hours)))
    return raw


def lookup_token(db: Session, raw: str, purposes: tuple[str, ...]) -> Invitation | None:
    inv = db.scalar(select(Invitation).where(Invitation.token_hash == hash_token(raw or "")))
    if inv is None or inv.used_at is not None or inv.expires_at < utcnow() or inv.purpose not in purposes:
        return None
    return inv


# ------------------------------------------------------------------ bootstrap / invite

def bootstrap_admin(db: Session, tenant_name: str, email: str, name: str) -> tuple[User, str]:
    """First-run: create the tenant and a tenant admin who completes enrolment via a one-time link."""
    if db.scalar(select(func.count()).select_from(User)):
        raise ServiceError("Users already exist; bootstrap is only for a fresh installation.")
    email = normalize_email(email)
    if not EMAIL_RE.match(email):
        raise ServiceError("Enter a valid email address.")
    tenant = Tenant(name=tenant_name.strip()[:200] or "Tenant")
    db.add(tenant)
    db.flush()
    user = User(tenant_id=tenant.id, email=email, display_name=name.strip()[:200] or email, status="invited")
    db.add(user)
    db.flush()
    user.roles.append(UserRole(user_id=user.id, role=ROLE_ADMIN, granted_by="bootstrap"))
    raw = _issue_token(db, user, "invite", get_settings().invite_ttl_hours, "bootstrap")
    record(db, Actor.cli("bootstrap"), "tenant_bootstrapped", tenant_id=tenant.id,
           target_type="user", target_id=user.id, detail={"email": email})
    db.commit()
    return user, raw


def invite_user(db: Session, auth: Auth, email: str, name: str, role: str, ip: str | None) -> tuple[User, str]:
    email = normalize_email(email)
    name = (name or "").strip()
    if not EMAIL_RE.match(email):
        raise ServiceError("Enter a valid email address.")
    if not 1 <= len(name) <= 200:
        raise ServiceError("Enter the person's name.")
    if role not in ROLES:
        raise ServiceError("Choose a valid role.")
    if db.scalar(select(User).where(User.email == email)):
        raise ServiceError("A user with that email already exists.")
    user = User(tenant_id=auth.tenant_id, email=email, display_name=name[:200], status="invited")
    db.add(user)
    db.flush()
    user.roles.append(UserRole(user_id=user.id, role=role, granted_by=auth.user.id))
    raw = _issue_token(db, user, "invite", get_settings().invite_ttl_hours, auth.user.id)
    record(db, Actor.user(auth.user), "invite_sent", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"email": email, "role": role})
    db.commit()
    return user, raw


def begin_enrollment(db: Session, raw: str, password: str, ip: str | None) -> tuple[User, str]:
    """Step 1 of invite / re-enrol: choose a password; an MFA secret is generated."""
    inv = lookup_token(db, raw, ("invite", "reenroll"))
    if inv is None:
        raise ServiceError("This link is invalid or has expired. Ask your administrator for a new one.", 404)
    user = db.get(User, inv.user_id)
    assert user is not None
    problems = check_password_policy(password, user.email)
    if problems:
        raise ServiceError(" ".join(problems))
    user.password_hash = hash_password(password)
    user.password_changed_at = utcnow()
    if not user.totp_secret_enc:
        user.totp_secret_enc = encrypt_secret(totp_new_secret())
    record(db, Actor.user(user), "enrollment_password_set", tenant_id=user.tenant_id,
           target_type="user", target_id=user.id, ip=ip)
    db.commit()
    return user, decrypt_secret(user.totp_secret_enc)


def pending_enrollment(db: Session, raw: str) -> tuple[User, str] | None:
    """For step 2: the user and secret, only after step 1 has set a password."""
    inv = lookup_token(db, raw, ("invite", "reenroll"))
    if inv is None:
        return None
    user = db.get(User, inv.user_id)
    if user is None or not user.password_hash or not user.totp_secret_enc or user.mfa_enrolled:
        return None
    return user, decrypt_secret(user.totp_secret_enc)


def complete_enrollment(db: Session, raw: str, code: str, ip: str | None) -> tuple[User, list[str]]:
    inv = lookup_token(db, raw, ("invite", "reenroll"))
    if inv is None:
        raise ServiceError("This link is invalid or has expired.", 404)
    user = db.get(User, inv.user_id)
    assert user is not None
    if not user.password_hash or not user.totp_secret_enc:
        raise ServiceError("Choose a password first.")
    step = totp_verify(decrypt_secret(user.totp_secret_enc), code, 0)
    if step is None:
        record(db, Actor.user(user), "mfa_failed", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip, detail={"phase": "enrollment"})
        db.commit()
        raise ServiceError("That code is not valid. Check your authenticator app and try again.")
    user.last_totp_step = step
    user.mfa_enrolled = True
    user.status = "active"
    user.failed_attempts = 0
    inv.used_at = utcnow()
    for rc in db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id)):
        db.delete(rc)
    codes = generate_recovery_codes()
    for c in codes:
        db.add(RecoveryCode(user_id=user.id, code_hmac=recovery_hmac(c)))
    record(db, Actor.user(user), "mfa_enrolled", tenant_id=user.tenant_id, target_type="user",
           target_id=user.id, ip=ip)
    record(db, Actor.user(user), "invite_accepted", tenant_id=user.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"purpose": inv.purpose})
    db.commit()
    return user, codes


# ------------------------------------------------------------------ authentication

def _register_failure(db: Session, user: User, reason: str, ip: str | None) -> None:
    s = get_settings()
    user.failed_attempts = (user.failed_attempts or 0) + 1
    record(db, Actor.user(user), "login_failed" if reason != "bad_reauth" else "reauth_failed",
           tenant_id=user.tenant_id, target_type="user", target_id=user.id, outcome="denied", ip=ip,
           detail={"reason": reason})
    if user.failed_attempts >= s.max_failed_logins:
        user.locked_until = utcnow() + timedelta(minutes=s.lockout_minutes)
        user.failed_attempts = 0
        record(db, Actor.user(user), "lockout_triggered", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip, detail={"minutes": s.lockout_minutes})
    db.commit()


def verify_second_factor(db: Session, user: User, code: str, ip: str | None) -> str | None:
    """Return 'totp' or 'recovery' when valid. Each TOTP step and recovery code works once."""
    code = (code or "").strip()
    if not user.totp_secret_enc:
        return None
    step = totp_verify(decrypt_secret(user.totp_secret_enc), code, user.last_totp_step or 0)
    if step is not None:
        res = db.execute(update(User).where(User.id == user.id, User.last_totp_step < step)
                         .values(last_totp_step=step))
        if res.rowcount == 1:
            user.last_totp_step = step
            return "totp"
        return None
    if re.fullmatch(r"[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}", code):
        rc = db.scalar(select(RecoveryCode).where(
            RecoveryCode.user_id == user.id, RecoveryCode.code_hmac == recovery_hmac(code),
            RecoveryCode.used_at.is_(None)))
        if rc is not None:
            rc.used_at = utcnow()
            record(db, Actor.user(user), "recovery_code_used", tenant_id=user.tenant_id,
                   target_type="user", target_id=user.id, ip=ip)
            return "recovery"
    return None


def create_session(db: Session, user: User, ip: str | None, user_agent: str | None) -> str:
    raw = new_token()
    db.add(SessionRecord(id=hash_token(raw), user_id=user.id, csrf_token=new_token(24), ip=ip,
                         user_agent=(user_agent or "")[:300] or None))
    record(db, Actor.user(user), "session_created", tenant_id=user.tenant_id, target_type="user",
           target_id=user.id, ip=ip)
    return raw


def authenticate(db: Session, email: str, password: str, code: str, ip: str | None,
                 user_agent: str | None) -> tuple[str, User] | None:
    """Returns (session_cookie_value, user) or None. The caller shows one generic error."""
    email = normalize_email(email)
    user = db.scalar(select(User).where(User.email == email))
    now = utcnow()
    if user is None or user.status != "active" or not user.mfa_enrolled:
        verify_password(dummy_hash(), password)  # equalise timing, do not reveal account state
        record(db, Actor.anonymous(email), "login_failed", outcome="denied", ip=ip,
               detail={"reason": "unknown_or_inactive"})
        db.commit()
        return None
    if user.locked_until and user.locked_until > now:
        verify_password(dummy_hash(), password)
        record(db, Actor.user(user), "login_failed", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip, detail={"reason": "locked"})
        db.commit()
        return None
    if not verify_password(user.password_hash, password):
        _register_failure(db, user, "bad_password", ip)
        return None
    if verify_second_factor(db, user, code, ip) is None:
        record(db, Actor.user(user), "mfa_failed", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip)
        _register_failure(db, user, "bad_mfa", ip)
        return None
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    raw = create_session(db, user, ip, user_agent)
    record(db, Actor.user(user), "login_success", tenant_id=user.tenant_id, target_type="user",
           target_id=user.id, ip=ip)
    db.commit()
    return raw, user


def reauthenticate(db: Session, user: User, password: str, code: str, ip: str | None) -> bool:
    """Step-up check for high-stakes actions (approving a job)."""
    if not verify_password(user.password_hash, password):
        _register_failure(db, user, "bad_reauth", ip)
        return False
    if verify_second_factor(db, user, code, ip) is None:
        record(db, Actor.user(user), "mfa_failed", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip, detail={"phase": "reauth"})
        _register_failure(db, user, "bad_reauth", ip)
        return False
    record(db, Actor.user(user), "reauth_success", tenant_id=user.tenant_id, target_type="user",
           target_id=user.id, ip=ip)
    return True  # caller commits together with the action


def revoke_sessions(db: Session, user_id: str, *, except_id: str | None = None) -> int:
    n = 0
    for s in db.scalars(select(SessionRecord).where(SessionRecord.user_id == user_id,
                                                     SessionRecord.revoked_at.is_(None))):
        if s.id != except_id:
            s.revoked_at = utcnow()
            n += 1
    return n


def logout(db: Session, auth: Auth, ip: str | None) -> None:
    auth.session.revoked_at = utcnow()
    record(db, Actor.user(auth.user), "session_revoked", tenant_id=auth.tenant_id, target_type="user",
           target_id=auth.user.id, ip=ip, detail={"reason": "logout"})
    db.commit()


# ------------------------------------------------------------------ admin actions

def _active_admins(db: Session, tenant_id: str, exclude: str | None = None) -> int:
    q = (select(func.count()).select_from(User).join(UserRole, UserRole.user_id == User.id)
         .where(User.tenant_id == tenant_id, User.status == "active", UserRole.role == ROLE_ADMIN))
    if exclude:
        q = q.where(User.id != exclude)
    return db.scalar(q) or 0


def get_user(db: Session, tenant_id: str, user_id: str) -> User:
    user = db.get(User, user_id)
    if user is None or user.tenant_id != tenant_id:
        raise ServiceError("User not found.", 404)
    return user


def list_users(db: Session, tenant_id: str) -> list[User]:
    return list(db.scalars(select(User).where(User.tenant_id == tenant_id).order_by(User.email)).unique())


def set_role(db: Session, auth: Auth, user_id: str, role: str, ip: str | None) -> None:
    user = get_user(db, auth.tenant_id, user_id)
    if role not in ROLES:
        raise ServiceError("Choose a valid role.")
    if user.id == auth.user.id:
        raise ServiceError("You cannot change your own role.")
    old = user.role
    if old == role:
        return
    if old == ROLE_ADMIN and user.status == "active" and _active_admins(db, auth.tenant_id, user.id) == 0:
        raise ServiceError("At least one active tenant admin is required.")
    row = user.roles[0]
    row.role, row.granted_by, row.granted_at = role, auth.user.id, utcnow()
    record(db, Actor.user(auth.user), "role_revoked", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"role": old})
    record(db, Actor.user(auth.user), "role_granted", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"role": role})
    db.commit()


def deactivate_user(db: Session, auth: Auth, user_id: str, ip: str | None) -> None:
    user = get_user(db, auth.tenant_id, user_id)
    if user.id == auth.user.id:
        raise ServiceError("You cannot deactivate your own account.")
    if user.role == ROLE_ADMIN and user.status == "active" and _active_admins(db, auth.tenant_id, user.id) == 0:
        raise ServiceError("At least one active tenant admin is required.")
    user.status = "disabled"
    n = revoke_sessions(db, user.id)
    record(db, Actor.user(auth.user), "user_deactivated", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"sessions_revoked": n})
    db.commit()


def reactivate_user(db: Session, auth: Auth, user_id: str, ip: str | None) -> None:
    user = get_user(db, auth.tenant_id, user_id)
    if user.status != "disabled":
        raise ServiceError("That user is not deactivated.")
    user.status = "active" if user.mfa_enrolled and user.password_hash else "invited"
    user.failed_attempts = 0
    user.locked_until = None
    record(db, Actor.user(auth.user), "user_reactivated", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip)
    db.commit()


def admin_revoke_sessions(db: Session, auth: Auth, user_id: str, ip: str | None) -> int:
    user = get_user(db, auth.tenant_id, user_id)
    n = revoke_sessions(db, user.id)
    record(db, Actor.user(auth.user), "session_revoked", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"reason": "admin", "count": n})
    db.commit()
    return n


def create_invite_link(db: Session, auth: Auth, user_id: str, ip: str | None) -> str:
    """New invitation link for a user who has not finished enrolment."""
    user = get_user(db, auth.tenant_id, user_id)
    if user.status != "invited":
        raise ServiceError("That user has already finished setting up their account.")
    raw = _issue_token(db, user, "invite", get_settings().invite_ttl_hours, auth.user.id)
    record(db, Actor.user(auth.user), "invite_sent", tenant_id=auth.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"email": user.email, "reissued": True})
    db.commit()
    return raw


def create_reset_link(db: Session, auth: Auth, user_id: str, ip: str | None) -> str:
    user = get_user(db, auth.tenant_id, user_id)
    if user.status != "active":
        raise ServiceError("Only active users can have their password reset.")
    raw = _issue_token(db, user, "reset", get_settings().reset_ttl_hours, auth.user.id)
    record(db, Actor.user(auth.user), "password_reset_requested", tenant_id=auth.tenant_id,
           target_type="user", target_id=user.id, ip=ip)
    db.commit()
    return raw


def complete_reset(db: Session, raw: str, password: str, code: str, ip: str | None) -> User:
    inv = lookup_token(db, raw, ("reset",))
    if inv is None:
        raise ServiceError("This link is invalid or has expired. Ask your administrator for a new one.", 404)
    user = db.get(User, inv.user_id)
    assert user is not None
    if user.status != "active":
        raise ServiceError("This account cannot be reset.", 404)
    problems = check_password_policy(password, user.email)
    if problems:
        raise ServiceError(" ".join(problems))  # nothing consumed yet, so the link and code stay usable
    if verify_second_factor(db, user, code, ip) is None:
        record(db, Actor.user(user), "mfa_failed", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip, detail={"phase": "password_reset"})
        _register_failure(db, user, "bad_mfa", ip)
        raise ServiceError("That authenticator code is not valid.")
    user.password_hash = hash_password(password)
    user.password_changed_at = utcnow()
    inv.used_at = utcnow()
    revoke_sessions(db, user.id)
    record(db, Actor.user(user), "password_reset_completed", tenant_id=user.tenant_id,
           target_type="user", target_id=user.id, ip=ip)
    db.commit()
    return user


def request_mfa_reset(db: Session, auth: Auth, user_id: str, reason: str, ip: str | None) -> AdminApproval:
    user = get_user(db, auth.tenant_id, user_id)
    reason = (reason or "").strip()
    if not 3 <= len(reason) <= 300:
        raise ServiceError("Give a short reason (3 to 300 characters).")
    if user.status != "active":
        raise ServiceError("Only active users can have MFA reset.")
    existing = db.scalar(select(AdminApproval).where(
        AdminApproval.target_user_id == user.id, AdminApproval.kind == "mfa_reset",
        AdminApproval.status == "pending"))
    if existing:
        raise ServiceError("An MFA reset for that user is already waiting for approval.")
    appr = AdminApproval(tenant_id=auth.tenant_id, kind="mfa_reset", target_user_id=user.id,
                         requested_by=auth.user.id, reason=reason)
    db.add(appr)
    db.flush()
    record(db, Actor.user(auth.user), "mfa_reset_requested", tenant_id=auth.tenant_id,
           target_type="user", target_id=user.id, ip=ip, detail={"approval": appr.id})
    db.commit()
    return appr


def pending_admin_approvals(db: Session, tenant_id: str) -> list[AdminApproval]:
    return list(db.scalars(select(AdminApproval).where(
        AdminApproval.tenant_id == tenant_id, AdminApproval.status == "pending")
        .order_by(AdminApproval.created_at)).unique())


def _wipe_mfa(db: Session, user: User) -> None:
    user.mfa_enrolled = False
    user.totp_secret_enc = None
    user.password_hash = None
    user.last_totp_step = 0
    user.status = "invited"
    for rc in db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id)):
        db.delete(rc)
    revoke_sessions(db, user.id)


def decide_admin_approval(db: Session, auth: Auth, approval_id: str, approve: bool,
                          ip: str | None) -> str | None:
    """Second-admin decision. Returns a one-time re-enrolment link when approved."""
    appr = db.get(AdminApproval, approval_id)
    if appr is None or appr.tenant_id != auth.tenant_id or appr.status != "pending":
        raise ServiceError("That request is no longer pending.", 404)
    if appr.requested_by == auth.user.id:
        record(db, Actor.user(auth.user), "mfa_reset_approved", tenant_id=auth.tenant_id,
               target_type="user", target_id=appr.target_user_id, outcome="denied", ip=ip,
               detail={"reason": "self_approval_blocked", "approval": appr.id})
        db.commit()
        raise ServiceError("A different administrator must decide this request.", 403)
    appr.status = "approved" if approve else "rejected"
    appr.decided_by, appr.decided_at = auth.user.id, utcnow()
    raw = None
    if approve:
        target = appr.target_user
        _wipe_mfa(db, target)
        raw = _issue_token(db, target, "reenroll", get_settings().invite_ttl_hours, auth.user.id)
    record(db, Actor.user(auth.user), "mfa_reset_approved" if approve else "mfa_reset_rejected",
           tenant_id=auth.tenant_id, target_type="user", target_id=appr.target_user_id, ip=ip,
           detail={"approval": appr.id})
    db.commit()
    return raw


def break_glass_reset_mfa(db: Session, email: str) -> str:
    """CLI-only escape hatch (e.g. a single-admin tenant). Always audited."""
    user = db.scalar(select(User).where(User.email == normalize_email(email)))
    if user is None:
        raise ServiceError("No such user.", 404)
    _wipe_mfa(db, user)
    raw = _issue_token(db, user, "reenroll", get_settings().invite_ttl_hours, "cli")
    record(db, Actor.cli("break-glass"), "mfa_reset_approved", tenant_id=user.tenant_id,
           target_type="user", target_id=user.id, detail={"method": "cli_break_glass"})
    db.commit()
    return raw


# ------------------------------------------------------------------ self-service

def change_password(db: Session, auth: Auth, current: str, new: str, code: str, ip: str | None) -> None:
    user = auth.user
    if not verify_password(user.password_hash, current):
        _register_failure(db, user, "bad_reauth", ip)
        raise ServiceError("Your current password is not correct.")
    problems = check_password_policy(new, user.email)
    if problems:
        raise ServiceError(" ".join(problems))
    if verify_second_factor(db, user, code, ip) is None:
        record(db, Actor.user(user), "mfa_failed", tenant_id=user.tenant_id, target_type="user",
               target_id=user.id, outcome="denied", ip=ip, detail={"phase": "password_change"})
        _register_failure(db, user, "bad_reauth", ip)
        raise ServiceError("That authenticator code is not valid.")
    user.password_hash = hash_password(new)
    user.password_changed_at = utcnow()
    n = revoke_sessions(db, user.id, except_id=auth.session.id)
    record(db, Actor.user(user), "password_changed", tenant_id=user.tenant_id, target_type="user",
           target_id=user.id, ip=ip, detail={"other_sessions_revoked": n})
    db.commit()


def my_sessions(db: Session, user_id: str) -> list[SessionRecord]:
    return list(db.scalars(select(SessionRecord).where(
        SessionRecord.user_id == user_id, SessionRecord.revoked_at.is_(None))
        .order_by(SessionRecord.created_at.desc())))


def revoke_my_session(db: Session, auth: Auth, prefix: str, ip: str | None) -> None:
    for s in my_sessions(db, auth.user.id):
        if s.id.startswith(prefix) and len(prefix) >= 8:
            s.revoked_at = utcnow()
            record(db, Actor.user(auth.user), "session_revoked", tenant_id=auth.tenant_id,
                   target_type="user", target_id=auth.user.id, ip=ip, detail={"reason": "self"})
            db.commit()
            return
    raise ServiceError("Session not found.", 404)
