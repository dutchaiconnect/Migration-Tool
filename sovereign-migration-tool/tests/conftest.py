import time

import pytest

from smt import config, db, security


class Clock:
    """Deterministic TOTP clock: every code() call moves one 30 s step forward so replay protection never bites."""

    def __init__(self):
        self.step = int(time.time() // 30)

    def code(self, secret: str) -> str:
        import pyotp
        self.step += 1
        return pyotp.TOTP(secret).generate_otp(self.step)


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(security, "current_step", lambda: c.step)
    return c


@pytest.fixture
def env(tmp_path, monkeypatch, clock):
    monkeypatch.setenv("SMT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SMT_COOKIE_SECURE", "false")
    monkeypatch.setenv("SMT_BASE_URL", "http://testserver")
    monkeypatch.setenv("SMT_ALLOW_LOCAL_PROFILES", "true")
    for var in ("SMT_DATABASE_URL", "SMT_ALLOWED_TARGET_REGIONS", "SMT_ENFORCE_SOURCE_EU"):
        monkeypatch.delenv(var, raising=False)
    config.reset_settings_cache()
    db.dispose_engine()
    security.reset_signing_cache()
    security.limiter.reset()
    yield tmp_path
    db.dispose_engine()
    config.reset_settings_cache()
    security.reset_signing_cache()


@pytest.fixture
def app(env):
    from fastapi.testclient import TestClient
    from smt.main import create_app
    with TestClient(create_app()) as c:
        yield c
