"""HTTP client for the control plane. Outbound only; the agent never listens on a port."""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from urllib.parse import urlparse

import httpx

from . import __version__
from .config import AgentConfig
from .verify import fingerprint_of


class ClientError(Exception):
    pass


def _check_url(cfg: AgentConfig) -> None:
    u = urlparse(cfg.control_plane_url)
    if u.scheme == "https":
        return
    if u.scheme == "http" and (cfg.allow_insecure_http or u.hostname in ("localhost", "127.0.0.1", "::1")):
        return
    raise ClientError("control_plane_url must be https:// (plain http is only allowed for localhost)")


class ControlPlane:
    def __init__(self, cfg: AgentConfig) -> None:
        _check_url(cfg)
        self.cfg = cfg
        self.state: dict = {}
        if cfg.state_file.exists():
            self.state = json.loads(cfg.state_file.read_text())
        verify: bool | str = cfg.ca_bundle or True
        cert = (cfg.client_cert, cfg.client_key) if cfg.client_cert and cfg.client_key else None
        self.http = httpx.Client(base_url=cfg.control_plane_url, timeout=30, verify=verify, cert=cert)

    def _save(self) -> None:
        self.cfg.state_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.cfg.state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(self.state, fh)

    @property
    def registered(self) -> bool:
        return bool(self.state.get("agent_key"))

    def _hdr(self) -> dict:
        return {"Authorization": f"Bearer {self.state['agent_key']}"}

    def register(self, token: str, pin: str | None = None) -> str:
        pin = (pin or self.cfg.pinned_fingerprint or "").lower()
        if not pin:
            raise ClientError("a pinned control-plane fingerprint is required (--pin or pinned_fingerprint)")
        r = self.http.post("/agent/v1/register", json={
            "token": token, "profiles": [p.public() for p in self.cfg.profiles.values()],
            "version": __version__, "host": socket.gethostname()})
        if r.status_code != 200:
            raise ClientError(f"registration refused ({r.status_code}): {r.json().get('detail', '') if r.content else ''}")
        body = r.json()
        got = fingerprint_of(body["public_key_pem"])
        if got != pin:
            raise ClientError(f"control-plane key fingerprint mismatch: expected {pin}, got {got}. Not trusting this server.")
        self.state = {"agent_id": body["agent_id"], "agent_key": body["agent_key"],
                      "public_key_pem": body["public_key_pem"], "fingerprint": got}
        self._save()
        return got

    def _post(self, path: str, body: dict) -> dict:
        r = self.http.post(path, json=body, headers=self._hdr())
        if r.status_code == 401:
            raise ClientError("the control plane rejected this agent's credentials (revoked?)")
        if r.status_code >= 400:
            raise ClientError(f"{path} failed ({r.status_code})")
        return r.json()

    def poll(self) -> dict:
        return self._post("/agent/v1/poll", {"profiles": [p.public() for p in self.cfg.profiles.values()],
                                               "version": __version__})

    def discovery(self, job_id: str, payload: dict) -> dict:
        return self._post(f"/agent/v1/jobs/{job_id}/discovery", payload)

    def progress(self, job_id: str, payload: dict) -> dict:
        return self._post(f"/agent/v1/jobs/{job_id}/progress", payload)

    def result(self, job_id: str, payload: dict) -> dict:
        return self._post(f"/agent/v1/jobs/{job_id}/result", payload)
