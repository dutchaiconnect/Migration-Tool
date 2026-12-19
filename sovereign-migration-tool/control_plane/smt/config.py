"""Runtime configuration, read from environment variables (prefix SMT_).

Sovereignty-relevant defaults live here: the allow-lists of EU target regions
and EU endpoint suffixes. Everything is explicit, nothing is fetched remotely.
"""
from __future__ import annotations

import base64
import logging
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

log = logging.getLogger("smt.config")

# OVHcloud Object Storage regions that are in the EU, per OVHcloud's endpoint
# documentation (docs.ovhcloud.com, "Endpoints and Object Storage geoavailability").
# London (uk) is deliberately absent: the UK is not an EU member state.
DEFAULT_TARGET_REGIONS = "gra,rbx,sbg,eu-west-par,eu-south-mil,de,waw"
DEFAULT_TARGET_SUFFIXES = ".io.cloud.ovh.net"
# Azure regions located in EU member states. Verify against your tenant's
# region list before production use; override with SMT_ALLOWED_SOURCE_REGIONS.
DEFAULT_SOURCE_REGIONS = (
    "westeurope,northeurope,francecentral,francesouth,germanywestcentral,"
    "germanynorth,swedencentral,polandcentral,italynorth,spaincentral"
)


def _csv(name: str, default: str) -> tuple[str, ...]:
    raw = os.environ.get(name, default)
    return tuple(x.strip().lower() for x in raw.split(",") if x.strip())


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    database_url: str
    data_dir: Path
    data_key: bytes
    signing_key_path: Path
    base_url: str
    cookie_secure: bool
    trust_proxy: bool
    session_idle_minutes: int
    session_absolute_hours: int
    approval_ttl_hours: int
    invite_ttl_hours: int
    reset_ttl_hours: int
    registration_ttl_hours: int
    spec_ttl_minutes: int
    lease_minutes: int
    max_failed_logins: int
    lockout_minutes: int
    reauth_note: str
    allowed_target_regions: tuple[str, ...]
    allowed_target_suffixes: tuple[str, ...]
    enforce_source_eu: bool
    allowed_source_regions: tuple[str, ...]
    agent_online_seconds: int
    breached_passwords_file: str | None
    est_efficiency: float
    est_transfers: int
    est_objects_per_second_per_transfer: float
    allow_local_profiles: bool

    @property
    def session_cookie_name(self) -> str:
        # The __Host- prefix makes browsers require Secure + Path=/ + no Domain.
        return "__Host-smt" if self.cookie_secure else "smt_session"

    @property
    def pre_cookie_name(self) -> str:
        return "__Host-smt-pre" if self.cookie_secure else "smt_pre"


def _load_or_create_key(path: Path, nbytes: int = 32) -> bytes:
    if path.exists():
        return path.read_bytes()
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(nbytes)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    log.warning("Generated new key file %s. Back it up separately from the database.", path)
    return key


def _data_key(data_dir: Path) -> bytes:
    raw = os.environ.get("SMT_DATA_KEY")
    if raw:
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if len(key) != 32:
            raise ValueError("SMT_DATA_KEY must be 32 bytes, urlsafe-base64 encoded")
        return key
    return _load_or_create_key(data_dir / "data.key")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    data_dir = Path(os.environ.get("SMT_DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        database_url=os.environ.get("SMT_DATABASE_URL", f"sqlite:///{data_dir}/smt.db"),
        data_dir=data_dir,
        data_key=_data_key(data_dir),
        signing_key_path=Path(os.environ.get("SMT_SIGNING_KEY_PATH", str(data_dir / "signing_key.pem"))),
        base_url=os.environ.get("SMT_BASE_URL", "https://localhost:8443").rstrip("/"),
        cookie_secure=_bool("SMT_COOKIE_SECURE", True),
        trust_proxy=_bool("SMT_TRUST_PROXY", False),
        session_idle_minutes=_int("SMT_SESSION_IDLE_MINUTES", 30),
        session_absolute_hours=_int("SMT_SESSION_ABSOLUTE_HOURS", 8),
        approval_ttl_hours=_int("SMT_APPROVAL_TTL_HOURS", 72),
        invite_ttl_hours=_int("SMT_INVITE_TTL_HOURS", 72),
        reset_ttl_hours=_int("SMT_RESET_TTL_HOURS", 24),
        registration_ttl_hours=_int("SMT_REGISTRATION_TTL_HOURS", 24),
        spec_ttl_minutes=_int("SMT_SPEC_TTL_MINUTES", 15),
        lease_minutes=_int("SMT_LEASE_MINUTES", 10),
        max_failed_logins=_int("SMT_MAX_FAILED_LOGINS", 5),
        lockout_minutes=_int("SMT_LOCKOUT_MINUTES", 15),
        reauth_note="Approving a job re-checks your password and a fresh authenticator code.",
        allowed_target_regions=_csv("SMT_ALLOWED_TARGET_REGIONS", DEFAULT_TARGET_REGIONS),
        allowed_target_suffixes=_csv("SMT_ALLOWED_TARGET_SUFFIXES", DEFAULT_TARGET_SUFFIXES),
        enforce_source_eu=_bool("SMT_ENFORCE_SOURCE_EU", True),
        allowed_source_regions=_csv("SMT_ALLOWED_SOURCE_REGIONS", DEFAULT_SOURCE_REGIONS),
        agent_online_seconds=_int("SMT_AGENT_ONLINE_SECONDS", 90),
        breached_passwords_file=os.environ.get("SMT_BREACHED_PASSWORDS_FILE"),
        # Planner heuristics. These are assumptions, not measurements: calibrate
        # them against a pilot migration before quoting windows to a customer.
        est_efficiency=float(os.environ.get("SMT_EST_EFFICIENCY", "0.7")),
        est_transfers=_int("SMT_EST_TRANSFERS", 8),
        est_objects_per_second_per_transfer=float(os.environ.get("SMT_EST_OBJ_PER_SEC", "10")),
        # Demo/test only: lets "local" storage profiles stand in for Azure and OVH. Never enable in production.
        allow_local_profiles=_bool("SMT_ALLOW_LOCAL_PROFILES", False),
    )


def reset_settings_cache() -> None:
    get_settings.cache_clear()
