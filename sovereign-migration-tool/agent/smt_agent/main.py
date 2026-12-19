"""smt-agent: register once, then poll the control plane and run signed, approved jobs."""
from __future__ import annotations

import argparse
import logging
import sys
import time

from . import __version__, config as cfgmod
from .client import ClientError, ControlPlane
from .executors import RcloneExecutor
from .verify import Refused, load_public_key, verify_job

log = logging.getLogger("smt_agent")


class Runner:
    def __init__(self, cfg: cfgmod.AgentConfig, cp: ControlPlane, ex: RcloneExecutor) -> None:
        self.cfg, self.cp, self.ex = cfg, cp, ex

    def handle(self, envelope: dict) -> None:
        key = load_public_key(self.cp.state["public_key_pem"])
        job_id = (envelope.get("spec") or {}).get("job_id", "")
        kind = (envelope.get("spec") or {}).get("kind", "discovery")
        try:
            spec = verify_job(envelope, key, self.cp.state["agent_id"], self.cfg)
        except Refused as e:
            log.warning("refused job %s: %s", job_id, e)
            self._fail(job_id, kind, f"Agent refused the job: {e}")
            return
        try:
            self.discovery(spec) if spec["kind"] == "discovery" else self.migrate(spec)
        except Exception as e:  # never leak stderr or paths: report a fixed, safe message
            log.exception("job %s crashed", job_id)
            self._fail(job_id, spec["kind"], f"Agent error: {type(e).__name__}")

    def _fail(self, job_id: str, kind: str, reason: str) -> None:
        if kind == "discovery":
            self.cp.discovery(job_id, {"failed": True, "reason": reason})
        else:
            self.cp.result(job_id, {"ok": False, "message": reason})

    # ------------------------------------------------------------ discovery (stages 0-2)

    def discovery(self, spec: dict) -> None:
        job_id = spec["job_id"]
        src, tgt = self.cfg.profiles[spec["source"]["profile"]], self.cfg.profiles[spec["target"]["profile"]]
        sc, tb = spec["source"]["container"], spec["target"]["bucket"]
        stages: list[dict] = []
        payload: dict = {"source": {"region": src.region}, "stages": stages}
        s_src, s_tgt = self.ex.check_credentials(src, sc), self.ex.check_credentials(tgt, tb)
        ok = s_src["ok"] and s_tgt["ok"]
        stages.append({"name": "credentials", "ok": ok,
                       "detail": f"source: {s_src['detail']}; target: {s_tgt['detail']}"})
        if not ok:
            self.cp.discovery(job_id, {**payload, "failed": True, "reason": "Credential or container check failed"})
            return
        try:
            inv = self.ex.inventory(src, sc)
            stages.append({"name": "inventory", "ok": True,
                           "detail": f"{inv['object_count']} objects, {inv['total_bytes']} bytes"})
        except RuntimeError as e:
            stages.append({"name": "inventory", "ok": False, "detail": str(e)})
            self.cp.discovery(job_id, {**payload, "failed": True, "reason": "Inventory scan failed"})
            return
        hs = self.ex.handshake(src, tgt, job_id, tb)
        stages.append({"name": "handshake", "ok": hs["ok"], "detail": hs["detail"]})
        self.cp.discovery(job_id, {**payload, "inventory": inv, "handshake": hs})

    # ------------------------------------------------------------ migration

    def migrate(self, spec: dict) -> None:
        job_id = spec["job_id"]
        src, tgt = self.cfg.profiles[spec["source"]["profile"]], self.cfg.profiles[spec["target"]["profile"]]
        sc, tb = spec["source"]["container"], spec["target"]["bucket"]
        last = {"t": 0.0}

        def on_progress(p: dict) -> bool:
            now = time.monotonic()
            if now - last["t"] < 4:
                return False
            last["t"] = now
            return bool(self.cp.progress(job_id, p).get("cancel"))

        c = self.ex.copy(src, sc, tgt, tb, on_progress)
        if c["rc"] == -1:
            self.cp.result(job_id, {"ok": False, "message": "Cancelled by request", "errors": c["errors"]})
            return
        if c["rc"] != 0:
            self.cp.result(job_id, {"ok": False, "message": "Copy finished with errors", "errors": max(c["errors"], 1),
                                    "objects_copied": c["transfers"], "bytes_copied": c["bytes"]})
            return
        v = self.ex.verify(src, sc, tgt, tb, on_progress)
        note = f"{v['unchecked_hashes']} objects verified by size only (no common hash)" if v["unchecked_hashes"] else ""
        self.cp.result(job_id, {"ok": v["differences"] == 0, "objects_copied": c["transfers"], "bytes_copied": c["bytes"],
                                "verify_differences": v["differences"], "verify_matching": v["matching"],
                                "errors": c["errors"], "message": note})


def run_loop(cfg: cfgmod.AgentConfig, once: bool = False) -> int:
    cp = ControlPlane(cfg)
    if not cp.registered:
        print("Agent is not registered. Run: smt-agent register --token <token> --pin <fingerprint>", file=sys.stderr)
        return 1
    runner = Runner(cfg, cp, RcloneExecutor(cfg))
    backoff = cfg.poll_seconds
    while True:
        try:
            resp = cp.poll()
            backoff = cfg.poll_seconds
            if resp.get("job"):
                runner.handle(resp["job"])
                if once:
                    return 0
                continue
        except ClientError as e:
            log.error("%s", e)
            if "rejected" in str(e):
                return 2
            backoff = min(backoff * 2, 300)
        except Exception as e:
            log.error("poll failed: %s", type(e).__name__)
            backoff = min(backoff * 2, 300)
        if once:
            return 0
        time.sleep(backoff)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="smt-agent")
    p.add_argument("-c", "--config", default="agent.yaml")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register")
    r.add_argument("--token", required=True)
    r.add_argument("--pin", help="control-plane key fingerprint shown in the admin console")
    run = sub.add_parser("run")
    run.add_argument("--once", action="store_true", help="poll once and exit (for testing)")
    sub.add_parser("profiles", help="show what this agent reports to the control plane")
    sub.add_parser("version")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if a.cmd == "version":
        print(__version__)
        return 0
    cfg = cfgmod.load(a.config)
    if a.cmd == "profiles":
        for pr in cfg.profiles.values():
            print(pr.public())
        return 0
    if a.cmd == "register":
        try:
            fp = ControlPlane(cfg).register(a.token, a.pin)
        except ClientError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(f"Registered. Trusted control-plane key fingerprint: {fp}")
        return 0
    return run_loop(cfg, getattr(a, "once", False))


if __name__ == "__main__":
    sys.exit(main())
