"""Request-level dependencies: sessions, role checks, CSRF, client IP."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import SessionRecord, User, utcnow
from .security import constant_eq, hash_token, limiter


class NeedsLogin(Exception):
    pass


class Forbidden(Exception):
    def __init__(self, message: str = "You do not have permission to do that.") -> None:
        super().__init__(message)
        self.message = message


class TooManyRequests(Exception):
    pass


@dataclass
class Auth:
    user: User
    session: SessionRecord

    @property
    def role(self) -> str:
        return self.user.role or ""

    @property
    def tenant_id(self) -> str:
        return self.user.tenant_id

    @property
    def csrf(self) -> str:
        return self.session.csrf_token


def client_ip(request: Request) -> str | None:
    if get_settings().trust_proxy:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            # Rightmost entry = the address our own trusted reverse proxy observed.
            return xff.split(",")[-1].strip()[:64]
    return request.client.host if request.client else None


def get_auth(request: Request, db: Session) -> Auth | None:
    s = get_settings()
    raw = request.cookies.get(s.session_cookie_name)
    if not raw:
        return None
    sess = db.get(SessionRecord, hash_token(raw))
    if sess is None or sess.revoked_at is not None:
        return None
    now = utcnow()
    if (now - sess.created_at > timedelta(hours=s.session_absolute_hours)
            or now - sess.last_seen > timedelta(minutes=s.session_idle_minutes)):
        sess.revoked_at = now
        db.commit()
        return None
    user = db.get(User, sess.user_id)
    if user is None or user.status != "active" or not user.role:
        return None
    if (now - sess.last_seen).total_seconds() > 30:
        sess.last_seen = now
        db.commit()
    return Auth(user=user, session=sess)


def require_auth(request: Request, db: Session = Depends(get_db)) -> Auth:
    auth = get_auth(request, db)
    if auth is None:
        raise NeedsLogin()
    return auth


def require_role(*roles: str):
    def dependency(auth: Auth = Depends(require_auth)) -> Auth:
        if auth.role not in roles:
            raise Forbidden()
        return auth
    return dependency


def check_csrf(auth: Auth, token: str | None) -> None:
    if not token or not constant_eq(token, auth.csrf):
        raise Forbidden("Invalid or missing CSRF token. Reload the page and try again.")


def pre_csrf_check(request: Request, token: str | None) -> None:
    """CSRF for forms shown before login (double-submit cookie, SameSite=Strict)."""
    cookie = request.cookies.get(get_settings().pre_cookie_name)
    if not cookie or not token or not constant_eq(cookie, token):
        raise Forbidden("This form expired. Reload the page and try again.")


def rate_limit(request: Request, bucket: str, limit: int, window_s: int) -> None:
    ip = client_ip(request) or "unknown"
    if not limiter.allow(f"{bucket}:{ip}", limit, window_s):
        raise TooManyRequests()
