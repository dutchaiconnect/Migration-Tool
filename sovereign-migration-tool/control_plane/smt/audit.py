"""Tamper-evident audit log.

Every event stores the SHA-256 of its own content chained to the previous event's hash.
The table is append-only at the database level (triggers) and `verify_chain` recomputes
the whole chain. The head hash can be exported and anchored outside the system
(e.g. a signed monthly report) so even a database owner cannot silently rewrite history.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .models import AuditEvent, AuditHead, utcnow
from .security import sha256_hex

_REDACT = ("password", "secret", "token", "code", "key", "signature")


@dataclass(frozen=True)
class Actor:
    type: str  # user | agent | system | cli | anonymous
    id: str | None
    label: str | None

    @staticmethod
    def user(u) -> "Actor":
        return Actor("user", u.id, u.email)

    @staticmethod
    def agent(a) -> "Actor":
        return Actor("agent", a.id, a.name)

    @staticmethod
    def system() -> "Actor":
        return Actor("system", None, "system")

    @staticmethod
    def cli(label: str = "cli") -> "Actor":
        return Actor("cli", None, label)

    @staticmethod
    def anonymous(label: str | None = None) -> "Actor":
        return Actor("anonymous", None, (label or "")[:320] or None)


def _redact(detail: dict | None) -> dict | None:
    if not detail:
        return None
    clean = {}
    for k, v in detail.items():
        if any(w in k.lower() for w in _REDACT):
            clean[k] = "[redacted]"
        else:
            clean[k] = v
    return clean


def _compute(prev: str, ev: AuditEvent) -> str:
    return sha256_hex([
        prev, ev.ts.isoformat(), ev.tenant_id, ev.actor_type, ev.actor_id, ev.actor_label,
        ev.action, ev.target_type, ev.target_id, ev.outcome, ev.ip, ev.detail,
    ])


def record(db: Session, actor: Actor, action: str, *, tenant_id: str | None = None,
           target_type: str | None = None, target_id: str | None = None,
           outcome: str = "success", ip: str | None = None, detail: dict | None = None) -> AuditEvent:
    """Append an event inside the caller's transaction. The caller commits."""
    # Dummy write takes the write lock (SQLite) / row lock (PostgreSQL) so appends serialise.
    db.execute(update(AuditHead).where(AuditHead.id == 1).values(count=AuditHead.count))
    prev, count = db.execute(
        select(AuditHead.last_hash, AuditHead.count).where(AuditHead.id == 1)).one()
    red = _redact(detail)
    ev = AuditEvent(
        ts=utcnow(), tenant_id=tenant_id, actor_type=actor.type, actor_id=actor.id,
        actor_label=actor.label, action=action, target_type=target_type, target_id=target_id,
        outcome=outcome, ip=ip, detail=json.dumps(red, sort_keys=True, separators=(",", ":")) if red else None,
        prev_hash=prev, hash="",
    )
    ev.hash = _compute(prev, ev)
    db.add(ev)
    db.execute(update(AuditHead).where(AuditHead.id == 1).values(last_hash=ev.hash, count=count + 1))
    db.flush()
    return ev


def verify_chain(db: Session) -> dict:
    prev = "0" * 64
    n = 0
    for ev in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
        if ev.prev_hash != prev or _compute(prev, ev) != ev.hash:
            return {"ok": False, "count": n, "bad_seq": ev.seq, "head": prev}
        prev = ev.hash
        n += 1
    head_hash, head_count = db.execute(select(AuditHead.last_hash, AuditHead.count)).one()
    ok = head_hash == prev and head_count == n
    return {"ok": ok, "count": n, "bad_seq": None if ok else -1, "head": prev}


def parse_detail(ev: AuditEvent) -> dict:
    try:
        return json.loads(ev.detail) if ev.detail else {}
    except ValueError:
        return {}
