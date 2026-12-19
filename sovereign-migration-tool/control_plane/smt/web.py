"""Shared helpers for the server-rendered web UI."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from fastapi import Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import jobs as jobsvc
from . import planner
from .config import get_settings
from .deps import Auth
from .models import ROLE_ADMIN, ROLE_APPROVER, ROLE_ENGINEER, ROLE_LABELS
from .security import new_token

BASE = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE / "templates"))

# Flash messages come from fixed keys in ?m=... so no user-controlled text is ever reflected.
FLASH = {
    "logged_out": ("ok", "You have been signed out."),
    "password_changed": ("ok", "Password changed. Your other sessions were signed out."),
    "password_reset": ("ok", "Password reset. Sign in with your new password."),
    "enrolled": ("ok", "Your account is ready. Sign in to continue."),
    "role_changed": ("ok", "Role updated."),
    "user_deactivated": ("ok", "User deactivated and signed out everywhere."),
    "user_reactivated": ("ok", "User reactivated."),
    "sessions_revoked": ("ok", "All sessions for that user were revoked."),
    "mfa_requested": ("ok", "MFA reset requested. A second administrator must approve it."),
    "mfa_rejected": ("ok", "Request rejected."),
    "agent_revoked": ("ok", "Agent revoked. Its credentials no longer work."),
    "job_created": ("ok", "Job created. Discovery will start when the agent next polls."),
    "approved": ("ok", "Plan approved. The engineer can now start the migration."),
    "rejected": ("ok", "Plan rejected."),
    "started": ("ok", "Migration queued for the agent."),
    "cancelled": ("ok", "Cancellation requested."),
    "session_revoked": ("ok", "Session revoked."),
    "expired": ("warn", "Your session expired. Please sign in again."),
    "audit_ok": ("ok", "Audit chain verified: no tampering detected."),
    "audit_bad": ("err", "Audit chain verification FAILED. Treat this as a security incident."),
}


def _fmt_dt(v: datetime | None) -> str:
    return v.strftime("%Y-%m-%d %H:%M UTC") if v else "-"


def _fmt_ts(v: datetime | None) -> str:
    return v.strftime("%Y-%m-%d %H:%M:%S") if v else "-"


templates.env.filters["dt"] = _fmt_dt
templates.env.filters["ts"] = _fmt_ts
templates.env.filters["bytes"] = planner.fmt_bytes
templates.env.filters["num"] = lambda v: f"{int(v or 0):,}"
templates.env.filters["duration"] = planner.fmt_duration
templates.env.filters["tojson_pretty"] = lambda v: json.dumps(v, indent=2, sort_keys=True)
templates.env.globals.update(STATUS_LABELS=jobsvc.STATUS_LABELS, ROLE_LABELS=ROLE_LABELS,
                             ROLE_ADMIN=ROLE_ADMIN, ROLE_ENGINEER=ROLE_ENGINEER, ROLE_APPROVER=ROLE_APPROVER)


def secure_cookie_kwargs() -> dict:
    return {"httponly": True, "secure": get_settings().cookie_secure, "samesite": "strict", "path": "/"}


def render(request: Request, name: str, auth: Auth | None = None, status: int = 200, **ctx) -> Response:
    s = get_settings()
    flash = FLASH.get(request.query_params.get("m", ""))
    pre = None
    csrf = auth.csrf if auth else None
    if auth is None:
        pre = request.cookies.get(s.pre_cookie_name) or new_token(24)
        csrf = pre
    resp = templates.TemplateResponse(request, name, {"auth": auth, "csrf": csrf, "flash": flash,
                                                      "settings": s, **ctx}, status_code=status)
    if pre and request.cookies.get(s.pre_cookie_name) != pre:
        resp.set_cookie(s.pre_cookie_name, pre, max_age=3600, **secure_cookie_kwargs())
    return resp


def redirect(url: str, m: str | None = None) -> RedirectResponse:
    if m:
        url += ("&" if "?" in url else "?") + "m=" + m
    return RedirectResponse(url, status_code=303)


def link(path: str) -> str:
    return get_settings().base_url + path
