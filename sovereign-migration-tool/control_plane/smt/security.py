"""Security primitives: password hashing, TOTP, secret encryption, signing, rate limiting.

Only well-known open-source libraries are used (argon2-cffi, pyotp, cryptography).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import lru_cache
from pathlib import Path

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import get_settings

# ---------------------------------------------------------------- passwords

_ph = PasswordHasher()  # Argon2id with argon2-cffi's RFC 9106 low-memory defaults

# A small built-in block list. Point SMT_BREACHED_PASSWORDS_FILE at a larger list
# (one password per line, e.g. an offline copy of a breached-password corpus).
_COMMON = {
    "password", "password1", "password123", "passw0rd", "123456789012", "1234567890123",
    "qwertyuiop12", "qwertyuiopas", "letmein12345", "welcome12345", "administrator",
    "iloveyou1234", "changeme1234", "changemenow1", "admin1234567", "adminadmin12",
    "password1234", "password12345", "p@ssw0rd1234", "abc123abc123", "000000000000",
    "111111111111", "123123123123", "123456123456", "correcthorse", "migration1234",
    "sovereign1234", "azureazure123", "ovhcloudovh12", "welcome2024!!", "welcome2025!!",
    "welcome2026!!", "summer2026!!!", "winter2026!!!",
}


@lru_cache(maxsize=1)
def _external_blocklist() -> frozenset[str]:
    path = get_settings().breached_passwords_file
    if not path or not Path(path).exists():
        return frozenset()
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return frozenset(line.strip().lower() for line in fh if line.strip())


MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 128


def check_password_policy(password: str, email: str = "") -> list[str]:
    """NIST SP 800-63B style: length + block list + context words, no composition rules."""
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LEN:
        problems.append(f"Use at least {MIN_PASSWORD_LEN} characters.")
    if len(password) > MAX_PASSWORD_LEN:
        problems.append(f"Use at most {MAX_PASSWORD_LEN} characters.")
    low = password.lower()
    if low in _COMMON or low in _external_blocklist():
        problems.append("That password appears in lists of commonly used or breached passwords.")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 4 and local in low:
        problems.append("The password must not contain your email name.")
    if len(set(password)) <= 3 and password:
        problems.append("The password is too repetitive.")
    return problems


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant-ish time: callers pass a dummy hash for unknown users."""
    if not password_hash:
        return False
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


@lru_cache(maxsize=1)
def dummy_hash() -> str:
    return _ph.hash("dummy-password-used-to-equalise-timing")


# ------------------------------------------------------------------ tokens

def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """High-entropy random tokens are stored as plain SHA-256 (no salt needed)."""
    return hashlib.sha256(token.encode()).hexdigest()


def constant_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# ------------------------------------------------------------ secret at rest

def _aes() -> AESGCM:
    return AESGCM(get_settings().data_key)


def encrypt_secret(plaintext: str) -> str:
    nonce = os.urandom(12)
    ct = _aes().encrypt(nonce, plaintext.encode(), b"smt-v1")
    return base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt_secret(blob: str) -> str:
    raw = base64.urlsafe_b64decode(blob.encode())
    return _aes().decrypt(raw[:12], raw[12:], b"smt-v1").decode()


# --------------------------------------------------------------------- TOTP

def current_step() -> int:
    """Module-level so tests can advance the clock deterministically."""
    return int(time.time() // 30)


def totp_new_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str, issuer: str = "Sovereign Migration") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def totp_verify(secret: str, code: str, last_step: int) -> int | None:
    """Return the matched time step, or None. A step may be used only once (replay protection)."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    cur = current_step()
    for off in (0, -1, 1):
        step = cur + off
        if hmac.compare_digest(totp.generate_otp(step), code) and step > last_step:
            return step
    return None


_RC_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def generate_recovery_codes(n: int = 10) -> list[str]:
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice(_RC_ALPHABET) for _ in range(10))
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


def recovery_hmac(code: str) -> str:
    norm = re.sub(r"[^a-z0-9]", "", code.lower())
    return hmac.new(get_settings().data_key, b"recovery:" + norm.encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ signing

def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_hex(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


@lru_cache(maxsize=1)
def signing_key() -> Ed25519PrivateKey:
    path = get_settings().signing_key_path
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)  # type: ignore[return-value]
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


def public_key_pem() -> str:
    return signing_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def public_key_fingerprint() -> str:
    raw = signing_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def sign_obj(obj) -> str:
    return base64.urlsafe_b64encode(signing_key().sign(canonical(obj))).decode()


def verify_obj(public_key: Ed25519PublicKey, obj, signature: str) -> bool:
    try:
        public_key.verify(base64.urlsafe_b64decode(signature.encode()), canonical(obj))
        return True
    except Exception:
        return False


def reset_signing_cache() -> None:
    signing_key.cache_clear()


# ------------------------------------------------------------- rate limiting

class RateLimiter:
    """In-process sliding window. Adequate for a single control-plane process (the V1
    deployment model); put an edge rate limit in front for multi-instance setups."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_s: int) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()
