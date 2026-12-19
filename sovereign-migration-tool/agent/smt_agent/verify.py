"""Everything the agent checks before it touches data. The agent trusts only its pinned key and its own policy."""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .config import AgentConfig

SKEW = timedelta(minutes=2)


class Refused(Exception):
    """The job must not run. The message is safe to report to the control plane."""


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def fingerprint_of(public_key_pem: str) -> str:
    key = serialization.load_pem_public_key(public_key_pem.encode())
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def load_public_key(pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode())
    if not isinstance(key, Ed25519PublicKey):
        raise Refused("unexpected key type")
    return key


def _sig_ok(key: Ed25519PublicKey, obj, signature: str) -> bool:
    try:
        key.verify(base64.urlsafe_b64decode(signature.encode()), canonical(obj))
        return True
    except Exception:
        return False


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.rstrip("Z"))


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def verify_job(envelope: dict, key: Ed25519PublicKey, agent_id: str, cfg: AgentConfig,
               now: datetime | None = None) -> dict:
    """Return the verified spec, or raise Refused."""
    now = now or now_utc()
    spec, sig = envelope.get("spec"), envelope.get("signature")
    if not isinstance(spec, dict) or not isinstance(sig, str) or not _sig_ok(key, spec, sig):
        raise Refused("job signature is invalid")
    if spec.get("agent_id") != agent_id:
        raise Refused("job is addressed to a different agent")
    if spec.get("kind") not in ("discovery", "migration"):
        raise Refused("unknown job kind")
    try:
        if _ts(spec["expires_at"]) < now or _ts(spec["issued_at"]) > now + SKEW:
            raise Refused("job spec is expired or not yet valid")
    except (KeyError, ValueError):
        raise Refused("job spec has no valid validity window")
    sovereignty_guard(spec, cfg)
    if spec["kind"] == "migration":
        verify_approval(spec, key, now)
    return spec


def sovereignty_guard(spec: dict, cfg: AgentConfig) -> None:
    """Independent of the control plane: judged only against this agent's own local policy."""
    tgt = cfg.profiles.get(spec["target"]["profile"])
    src = cfg.profiles.get(spec["source"]["profile"])
    if tgt is None or src is None:
        raise Refused("profile is not configured on this agent")
    if tgt.type == "local" or src.type == "local":
        if not cfg.allow_local_profiles:
            raise Refused("local profiles are not allowed on this agent")
        return
    if tgt.type != "s3":
        raise Refused("target must be an S3-compatible OVHcloud profile")
    if tgt.region not in cfg.allowed_target_regions:
        raise Refused(f"sovereignty guard: target region '{tgt.region}' is not allowed on this agent")
    if spec["target"].get("region") and spec["target"]["region"].lower() != tgt.region:
        raise Refused("sovereignty guard: job target region does not match the local profile")
    if not any(tgt.endpoint_host.endswith(s) for s in cfg.allowed_target_suffixes):
        raise Refused(f"sovereignty guard: endpoint '{tgt.endpoint_host}' is not an allowed OVHcloud endpoint")
    labels = tgt.endpoint_host.split(".")
    if not (len(labels) > 2 and labels[0] == "s3" and labels[1] == tgt.region):
        raise Refused("sovereignty guard: endpoint host does not belong to the declared target region")


def verify_approval(spec: dict, key: Ed25519PublicKey, now: datetime) -> None:
    ap = spec.get("approval") or {}
    proof, sig = ap.get("proof"), ap.get("signature")
    if not isinstance(proof, dict) or not isinstance(sig, str) or not _sig_ok(key, proof, sig):
        raise Refused("approval signature is invalid")
    if proof.get("decision") != "approved":
        raise Refused("plan was not approved")
    if proof.get("job_id") != spec["job_id"] or proof.get("plan_hash") != spec.get("plan_hash"):
        raise Refused("approval does not match this job and plan")
    if proof.get("approver_id") == proof.get("created_by"):
        raise Refused("approver and job creator are the same person")
    try:
        if _ts(proof["expires_at"]) < now:
            raise Refused("approval has expired")
    except (KeyError, ValueError):
        raise Refused("approval has no valid expiry")
