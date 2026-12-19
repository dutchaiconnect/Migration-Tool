"""Stages 3-5 of the discovery pipeline: classification, estimate, scored plan.

V1 is deliberately rule-based and explainable: every finding names the rule that produced it and
the estimate lists its assumptions. The constants are uncalibrated heuristics; calibrate them
against pilot migrations (see docs/ADMIN_GUIDE.md) before quoting windows to customers.

The planner only ever sees aggregates reported by the agent. Object names never reach it.
"""
from __future__ import annotations

from .config import Settings
from .security import sha256_hex

S3_MAX_KEY_BYTES = 1024
S3_MAX_OBJECT_BYTES = 5 * 1024 ** 4
MULTIPART_ATTENTION_BYTES = 5 * 1024 ** 3
SMALL_OBJECT_BYTES = 1024 ** 2
DEFAULT_MBPS = 100.0
LOW_MBPS = 10.0

SEVERITY_ORDER = {"blocker": 0, "warning": 1, "attention": 2, "info": 3}


def _f(fid: str, sev: str, title: str, detail: str) -> dict:
    return {"id": fid, "severity": sev, "title": title, "detail": detail}


def fmt_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if n < 1024 or unit == "PiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PiB"


def fmt_duration(seconds: float) -> str:
    s = int(round(seconds))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    if s < 86400:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} days"


def classify(d: dict, settings: Settings) -> list[dict]:
    inv = d.get("inventory") or {}
    hs = d.get("handshake") or {}
    flags = inv.get("flags") or {}
    out: list[dict] = []

    if not hs.get("ok"):
        out.append(_f("handshake_failed", "blocker", "Connectivity handshake failed",
                      hs.get("detail") or "The agent could not write and read back a test object on the target."))
    if not inv.get("object_count"):
        out.append(_f("empty_source", "warning", "Source container is empty",
                      "Nothing to migrate. Check the container name and the credential's permissions."))
    if flags.get("key_too_long"):
        out.append(_f("key_too_long", "blocker", "Object names exceed the S3 key limit",
                      f"{flags['key_too_long']} object(s) have names longer than {S3_MAX_KEY_BYTES} bytes."))
    if flags.get("control_chars"):
        out.append(_f("control_chars", "warning", "Object names contain control characters",
                      f"{flags['control_chars']} object(s) may be rejected or mangled by tooling. Review before approval."))
    if flags.get("archive_tier"):
        out.append(_f("archive_tier", "blocker", "Objects are in the Azure archive tier",
                      f"{flags['archive_tier']} object(s) must be rehydrated before they can be read."))
    if flags.get("trailing_dot_or_space"):
        out.append(_f("odd_names", "attention", "Names with trailing dots or spaces",
                      f"{flags['trailing_dot_or_space']} object(s) behave differently across platforms."))
    largest = inv.get("largest_object_bytes") or 0
    if largest > S3_MAX_OBJECT_BYTES:
        out.append(_f("object_too_large", "blocker", "An object exceeds the 5 TiB S3 limit", fmt_bytes(largest)))
    elif largest > MULTIPART_ATTENTION_BYTES:
        out.append(_f("large_objects", "attention", "Very large objects (multipart transfer)",
                      f"Largest object is {fmt_bytes(largest)}; plan for longer individual transfers."))
    count, total = inv.get("object_count") or 0, inv.get("total_bytes") or 0
    small = inv.get("small_object_count") or 0
    if count >= 1_000_000 and small / max(count, 1) > 0.8:
        out.append(_f("small_files", "attention", "Dominated by small objects",
                      "Request rate, not bandwidth, will limit speed. Consider more parallel transfers."))
    mbps = hs.get("throughput_mbps")
    if mbps is not None and mbps < LOW_MBPS:
        out.append(_f("low_bandwidth", "warning", "Measured throughput is low",
                      f"{mbps:.1f} Mbit/s measured. Check the network path between the agent and OVHcloud."))
    src_region = (d.get("source") or {}).get("region")
    if settings.enforce_source_eu and src_region and src_region.lower() not in settings.allowed_source_regions:
        out.append(_f("source_not_eu", "blocker", "Source region is outside the EU allow-list", src_region))
    if total and not mbps:
        out.append(_f("no_throughput", "info", "No throughput measurement",
                      f"Using a default of {DEFAULT_MBPS:.0f} Mbit/s for the estimate."))
    out.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return out


def estimate(d: dict, settings: Settings) -> dict:
    inv = d.get("inventory") or {}
    mbps = (d.get("handshake") or {}).get("throughput_mbps") or DEFAULT_MBPS
    total, count = inv.get("total_bytes") or 0, inv.get("object_count") or 0
    eff = settings.est_efficiency
    t_bytes = (total * 8) / (mbps * 1_000_000 * eff) if mbps > 0 else 0
    t_ops = count / (settings.est_transfers * settings.est_objects_per_second_per_transfer)
    secs = t_bytes + t_ops
    return {
        "seconds": int(secs), "human": fmt_duration(secs),
        "basis": {"total_bytes": total, "object_count": count, "throughput_mbps": mbps,
                  "efficiency": eff, "parallel_transfers": settings.est_transfers,
                  "objects_per_second_per_transfer": settings.est_objects_per_second_per_transfer},
        "formula": "bytes / (throughput x efficiency) + objects / (transfers x objects-per-second)",
        "confidence": "low: uncalibrated heuristic. Treat as order of magnitude until validated in a pilot.",
    }


def score(findings: list[dict]) -> int:
    if any(f["severity"] == "blocker" for f in findings):
        return 0
    s = 100 - 15 * sum(f["severity"] == "warning" for f in findings) \
        - 5 * sum(f["severity"] == "attention" for f in findings)
    return max(s, 10)


def build_plan(job, d: dict, settings: Settings) -> tuple[dict, str]:
    findings = classify(d, settings)
    inv = d.get("inventory") or {}
    plan = {
        "version": 1,
        "job_id": job.id,
        "source": {"profile": job.source_profile, "container": job.source_container, "region": job.source_region},
        "target": {"profile": job.target_profile, "bucket": job.target_bucket, "region": job.target_region},
        "inventory": {k: inv.get(k) for k in ("object_count", "total_bytes", "largest_object_bytes",
                                              "small_object_count", "size_buckets")},
        "findings": findings,
        "estimate": estimate(d, settings),
        "score": score(findings),
        "blocked": any(f["severity"] == "blocker" for f in findings),
        "sovereignty": {
            "target_region_allowed": (job.target_region or "").lower() in settings.allowed_target_regions,
            "target_region": job.target_region,
            "source_region": job.source_region,
            "object_names_leave_customer_network": False,
            "transfer_path": "agent -> OVHcloud S3 endpoint (EU). The control plane never carries customer data.",
        },
        "steps": [
            "Verify the signed job spec and approval proof (agent)",
            "Re-check target region and endpoint against the local allow-list (agent)",
            "rclone copy source -> target (never sync, never deletes)",
            "rclone check --one-way to verify every object arrived",
            "Report aggregate result (counts, bytes, mismatches); no object names",
        ],
        "method": {"engine": "rclone", "mode": "copy", "verify": "check --one-way", "deletes_source": False},
    }
    return plan, sha256_hex(plan)
