"""Agent configuration (YAML). Secrets are never in this file: profiles name environment variables."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
DEFAULT_REGIONS = ["gra", "rbx", "sbg", "eu-west-par", "eu-south-mil", "de", "waw"]
DEFAULT_SUFFIXES = [".io.cloud.ovh.net"]


class ConfigError(Exception):
    pass


@dataclass
class Profile:
    name: str
    type: str                      # azureblob | s3 | local
    region: str = ""
    endpoint_host: str = ""
    root: str = ""                 # local only
    options: dict = field(default_factory=dict)   # non-secret rclone options
    secret_env: dict = field(default_factory=dict)  # rclone option -> environment variable name

    def public(self) -> dict:
        """What the control plane may learn about this profile. No options, no secrets."""
        return {"name": self.name, "type": self.type, "endpoint_host": self.endpoint_host, "region": self.region}


@dataclass
class AgentConfig:
    control_plane_url: str
    pinned_fingerprint: str
    state_file: Path
    profiles: dict[str, Profile]
    allowed_target_regions: list[str]
    allowed_target_suffixes: list[str]
    allow_local_profiles: bool = False
    allow_insecure_http: bool = False
    ca_bundle: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    rclone_path: str = "rclone"
    poll_seconds: float = 10.0
    transfers: int = 8
    checkers: int = 8


def load(path: str | Path) -> AgentConfig:
    raw = yaml.safe_load(Path(path).read_text()) or {}
    try:
        profiles: dict[str, Profile] = {}
        for p in raw.get("profiles", []):
            name = str(p["name"])
            if not NAME_RE.match(name):
                raise ConfigError(f"invalid profile name: {name!r}")
            ptype = p["type"]
            if ptype not in ("azureblob", "s3", "local"):
                raise ConfigError(f"profile {name}: unsupported type {ptype!r}")
            profiles[name] = Profile(
                name=name, type=ptype, region=str(p.get("region", "")).lower(),
                endpoint_host=str(p.get("endpoint_host", "")).lower(), root=str(p.get("root", "")),
                options={str(k): str(v) for k, v in (p.get("options") or {}).items()},
                secret_env={str(k): str(v) for k, v in (p.get("secret_env") or {}).items()})
        base = Path(path).resolve().parent
        return AgentConfig(
            control_plane_url=str(raw["control_plane_url"]).rstrip("/"),
            pinned_fingerprint=str(raw.get("pinned_fingerprint", "")).lower(),
            state_file=(base / os.environ.get("SMT_AGENT_STATE_FILE", raw.get("state_file", "agent-state.json"))).resolve(),
            profiles=profiles,
            allowed_target_regions=[str(r).lower() for r in raw.get("allowed_target_regions", DEFAULT_REGIONS)],
            allowed_target_suffixes=[str(s).lower() for s in raw.get("allowed_target_suffixes", DEFAULT_SUFFIXES)],
            allow_local_profiles=bool(raw.get("allow_local_profiles", False)),
            allow_insecure_http=bool(raw.get("allow_insecure_http", False)),
            ca_bundle=raw.get("ca_bundle"), client_cert=raw.get("client_cert"), client_key=raw.get("client_key"),
            rclone_path=str(raw.get("rclone_path", os.environ.get("SMT_RCLONE", "rclone"))),
            poll_seconds=float(raw.get("poll_seconds", 10)),
            transfers=int(raw.get("transfers", 8)), checkers=int(raw.get("checkers", 8)))
    except KeyError as e:
        raise ConfigError(f"missing required setting: {e}") from None
