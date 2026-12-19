"""rclone-based execution. Credentials come from environment variables on the agent host and are
passed to rclone through its environment, never on a command line and never to the control plane.
Object names are read from rclone output only to compute aggregates, then discarded."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from typing import Callable

from .config import AgentConfig, Profile

SMALL = 1024 ** 2
BUCKETS = [("lt_1KiB", 1024), ("lt_1MiB", 1024 ** 2), ("lt_100MiB", 100 * 1024 ** 2), ("lt_1GiB", 1024 ** 3)]
HANDSHAKE_BYTES = 1024 ** 2

AUTH_RE = re.compile(r"AuthenticationFailed|AuthorizationFailure|AccessDenied|InvalidAccessKeyId|SignatureDoesNotMatch|"
                     r"\b40[13]\b|Forbidden|Unauthorized|credentials", re.I)
NET_RE = re.compile(r"no such host|timeout|timed out|connection refused|dial tcp|network is unreachable|"
                    r"TLS handshake|certificate|EOF", re.I)
NOTFOUND_RE = re.compile(r"NoSuchBucket|ContainerNotFound|directory not found|not found|\b404\b", re.I)


def classify_error(stderr: str) -> str:
    if AUTH_RE.search(stderr):
        return "authentication or authorisation failed"
    if NOTFOUND_RE.search(stderr):
        return "container or bucket not found"
    if NET_RE.search(stderr):
        return "network or TLS error reaching the endpoint"
    return "storage backend returned an error"


def _env_name(profile: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", profile).upper()


class RcloneExecutor:
    def __init__(self, cfg: AgentConfig) -> None:
        self.cfg = cfg
        self.empty_conf = cfg.state_file.parent / "rclone-empty.conf"
        self.empty_conf.touch(mode=0o600, exist_ok=True)

    # ---------------------------------------------------------------- configuration

    def env_for(self, profiles: list[Profile]) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith("RCLONE_")}
        for p in profiles:
            prefix = f"RCLONE_CONFIG_{_env_name(p.name)}_"
            if p.type == "local":
                env[prefix + "TYPE"] = "local"
            elif p.type == "s3":
                env[prefix + "TYPE"] = "s3"
                env[prefix + "PROVIDER"] = "Other"
                env[prefix + "ENDPOINT"] = f"https://{p.endpoint_host}"
                env[prefix + "REGION"] = p.region
                env[prefix + "LOCATION_CONSTRAINT"] = p.region
                env[prefix + "ACL"] = "private"
                env[prefix + "NO_CHECK_BUCKET"] = "true"  # never create buckets implicitly
            elif p.type == "azureblob":
                env[prefix + "TYPE"] = "azureblob"
            for k, v in p.options.items():
                env[prefix + k.upper()] = v
            for k, var in p.secret_env.items():
                val = os.environ.get(var)
                if val:
                    env[prefix + k.upper()] = val
        return env

    # def remote(self, p: Profile, container: str) -> str:
    #     if p.type == "local":
    #         return f"{_env_name(p.name)}:{p.root.rstrip('/')}/{container}"
    #     return f"{_env_name(p.name)}:{container}"
    def remote(self, p: Profile, container: str) -> str:
        if p.type == "local":
            # Plain path, not "NAME:path": Windows drive letters (D:/...) do not parse inside a remote spec.
            return f"{p.root.rstrip('/' + chr(92))}/{container}"
        return f"{_env_name(p.name)}:{container}"

    def _run(self, args: list[str], env: dict, input_bytes: bytes | None = None, timeout: int = 300):
        return subprocess.run([self.cfg.rclone_path, "--config", str(self.empty_conf), *args], env=env,
                              input=input_bytes, capture_output=True, timeout=timeout)

    # ---------------------------------------------------------------- stage 0

    def check_credentials(self, p: Profile, container: str) -> dict:
        env = self.env_for([p])
        try:
            r = self._run(["lsf", "--max-depth", "1", "--dirs-only", self.remote(p, container)], env, timeout=120)
        except subprocess.TimeoutExpired:
            return {"ok": False, "detail": "timed out reaching the endpoint"}
        if r.returncode != 0:
            return {"ok": False, "detail": classify_error(r.stderr.decode(errors="replace"))}
        return {"ok": True, "detail": "authenticated and container reachable"}

    # ---------------------------------------------------------------- stage 1

    def inventory(self, p: Profile, container: str) -> dict:
        env = self.env_for([p])
        inv = {"object_count": 0, "total_bytes": 0, "largest_object_bytes": 0, "small_object_count": 0,
               "size_buckets": {k: 0 for k, _ in BUCKETS} | {"ge_1GiB": 0},
               "flags": {"key_too_long": 0, "control_chars": 0, "archive_tier": 0, "trailing_dot_or_space": 0}}
        proc = subprocess.Popen([self.cfg.rclone_path, "--config", str(self.empty_conf), "lsf", "-R", "--files-only",
                                 "--format", "ps", "--separator", "|", self.remote(p, container)],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            name, _, size_s = line.rpartition("|")
            try:
                size = int(size_s)
            except ValueError:
                continue
            inv["object_count"] += 1
            inv["total_bytes"] += size
            inv["largest_object_bytes"] = max(inv["largest_object_bytes"], size)
            if size < SMALL:
                inv["small_object_count"] += 1
            for label, limit in BUCKETS:
                if size < limit:
                    inv["size_buckets"][label] += 1
                    break
            else:
                inv["size_buckets"]["ge_1GiB"] += 1
            f = inv["flags"]
            if len(name.encode("utf-8", "replace")) > 1024:
                f["key_too_long"] += 1
            if any(ord(c) < 32 or ord(c) == 127 for c in name):
                f["control_chars"] += 1
            if any(part.endswith((".", " ")) for part in name.split("/")):
                f["trailing_dot_or_space"] += 1
            # `name` goes out of scope here: object names are never stored or transmitted.
        err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        if proc.wait() != 0:
            raise RuntimeError(classify_error(err))
        return inv

    # ---------------------------------------------------------------- stage 2

    def handshake(self, src: Profile, tgt: Profile, job_id: str, bucket: str) -> dict:
        """Write, read back and delete a 1 MiB test object on the target. Measures real throughput."""
        env = self.env_for([tgt])
        payload = os.urandom(HANDSHAKE_BYTES)
        key = f"{self.remote(tgt, bucket)}/.smt-handshake-{job_id}"
        t0 = time.monotonic()
        try:
            w = self._run(["rcat", key], env, payload, timeout=120)
            dt = max(time.monotonic() - t0, 1e-3)
            if w.returncode != 0:
                return {"ok": False, "detail": "could not write a test object: " + classify_error(w.stderr.decode(errors="replace"))}
            r = self._run(["cat", key], env, timeout=120)
            ok = r.returncode == 0 and hashlib.sha256(r.stdout).digest() == hashlib.sha256(payload).digest()
            self._run(["deletefile", key], env, timeout=60)  # remove our own test object only
        except subprocess.TimeoutExpired:
            return {"ok": False, "detail": "timed out writing to the target"}
        if not ok:
            return {"ok": False, "detail": "test object did not read back identically"}
        return {"ok": True, "detail": "wrote, read back and removed a 1 MiB test object",
                "throughput_mbps": round(HANDSHAKE_BYTES * 8 / dt / 1_000_000, 2), "latency_ms": round(dt * 1000, 1)}

    # ---------------------------------------------------------------- migration

    def _stream(self, args: list[str], env: dict, on_stats: Callable[[dict], bool]) -> tuple[int, str]:
        """Run rclone with JSON logs. Only stats and summary lines are kept; per-file lines are dropped."""
        proc = subprocess.Popen([self.cfg.rclone_path, "--config", str(self.empty_conf), *args,
                                 "--use-json-log", "-v", "--stats", "5s"],
                                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        assert proc.stderr is not None
        summary: list[str] = []
        stopped = False
        for raw in proc.stderr:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if "stats" in rec and on_stats(rec["stats"]):
                stopped = True
                proc.terminate()
                break
            msg = str(rec.get("msg", ""))
            if re.search(r"differences found|matching files|could not be checked|errors? while checking", msg):
                summary.append(msg)
        rc = proc.wait()
        return (-1 if stopped else rc), "\n".join(summary)

    def copy(self, src: Profile, sc: str, tgt: Profile, tb: str, on_progress: Callable[[dict], bool]) -> dict:
        env = self.env_for([src, tgt])
        last = {"bytes": 0, "totalBytes": 0, "transfers": 0, "totalTransfers": 0, "errors": 0}

        def on_stats(s: dict) -> bool:
            last.update({k: s.get(k, last[k]) for k in last})
            return on_progress({"bytes_done": last["bytes"], "bytes_total": last["totalBytes"],
                                "objects_done": last["transfers"], "objects_total": last["totalTransfers"],
                                "errors": last["errors"], "stage": "copy"})

        rc, _ = self._stream(["copy", self.remote(src, sc), self.remote(tgt, tb), "--transfers", str(self.cfg.transfers),
                              "--checkers", str(self.cfg.checkers), "--retries", "3"], env, on_stats)
        return {"rc": rc, **last}

    def verify(self, src: Profile, sc: str, tgt: Profile, tb: str, on_progress: Callable[[dict], bool]) -> dict:
        env = self.env_for([src, tgt])
        rc, summary = self._stream(["check", "--one-way", self.remote(src, sc), self.remote(tgt, tb),
                                    "--checkers", str(self.cfg.checkers)], env,
                                   lambda s: on_progress({"stage": "verify"}))
        diffs = re.search(r"(\d+) differences found", summary)
        match = re.search(r"(\d+) matching files", summary)
        unchecked = re.search(r"(\d+) hashes could not be checked", summary)
        return {"rc": rc, "differences": int(diffs.group(1)) if diffs else (0 if rc == 0 else 1),
                "matching": int(match.group(1)) if match else 0,
                "unchecked_hashes": int(unchecked.group(1)) if unchecked else 0}
