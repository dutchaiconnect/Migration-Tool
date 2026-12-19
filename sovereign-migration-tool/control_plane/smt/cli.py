"""Operator command line: bootstrap, break-glass MFA reset, audit verification, key generation."""
from __future__ import annotations

import argparse
import sys

from sqlalchemy import select

from . import users as usersvc
from .audit import Actor, record, verify_chain
from .config import get_settings
from .db import init_db, session_factory
from .models import User
from .security import public_key_fingerprint, signing_key


def _link(path: str) -> str:
    return get_settings().base_url + path


def cmd_bootstrap(a) -> int:
    init_db()
    with session_factory()() as db:
        try:
            _user, raw = usersvc.bootstrap_admin(db, a.tenant, a.email, a.name)
        except usersvc.ServiceError as e:
            print(f"error: {e.message}", file=sys.stderr)
            return 1
    print("Tenant and first admin created. Open this one-time link to set the password and authenticator:")
    print(_link(f"/invite/{raw}"))
    return 0


def cmd_reset_mfa(a) -> int:
    init_db()
    with session_factory()() as db:
        try:
            raw = usersvc.break_glass_reset_mfa(db, a.email)
        except usersvc.ServiceError as e:
            print(f"error: {e.message}", file=sys.stderr)
            return 1
    print("MFA and password wiped, sessions revoked. Re-enrolment link (single use):")
    print(_link(f"/invite/{raw}"))
    return 0


def cmd_verify_audit(a) -> int:
    init_db()
    with session_factory()() as db:
        res = verify_chain(db)
    print(f"events={res['count']} ok={res['ok']} head={res['head']}")
    return 0 if res["ok"] else 2


def cmd_gen_keys(a) -> int:
    init_db()
    signing_key()
    print("Control-plane signing key present. Fingerprint to pin in agents:")
    print(public_key_fingerprint())
    return 0


def cmd_list_users(a) -> int:
    init_db()
    with session_factory()() as db:
        for u in db.scalars(select(User).order_by(User.email)).unique():
            print(f"{u.email}\t{u.role}\t{u.status}")
    return 0


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m smt")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap", help="create the tenant and first admin (fresh install only)")
    b.add_argument("--tenant", required=True)
    b.add_argument("--email", required=True)
    b.add_argument("--name", required=True)
    b.set_defaults(fn=cmd_bootstrap)
    r = sub.add_parser("reset-mfa", help="break-glass: wipe a user's password and MFA, issue a re-enrolment link")
    r.add_argument("--email", required=True)
    r.set_defaults(fn=cmd_reset_mfa)
    sub.add_parser("verify-audit", help="verify the audit hash chain").set_defaults(fn=cmd_verify_audit)
    sub.add_parser("gen-keys", help="create the signing key if missing and print its fingerprint").set_defaults(fn=cmd_gen_keys)
    sub.add_parser("list-users", help="list users").set_defaults(fn=cmd_list_users)
    a = p.parse_args()
    sys.exit(a.fn(a))
