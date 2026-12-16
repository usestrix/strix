# ruff: noqa: INP001 -- standalone offline script, not a package
"""Offline-only comparison of a saved Strix report and independent HTTP counters.

Does not import Strix, read credentials, send requests or grant permission to run.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


MAX_BYTES = 4 * 1024 * 1024
CHECKS = ("scope", "required_headers", "total_requests", "peak_1s")
UNKNOWN = "unknown"
OVER = "violation"
WITHIN = "within_reported_limits"


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate key")
    return values


def reject_constant(_value: str) -> None:
    raise ValueError("nonfinite value")


def read_object(path: Path) -> tuple[dict[str, Any], str]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("oversized file")
    obj = json.loads(
        raw.decode("utf-8-sig"), object_pairs_hook=unique_object, parse_constant=reject_constant
    )
    if not isinstance(obj, dict):
        raise TypeError("expected object")
    return obj, hashlib.sha256(raw).hexdigest()


def count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid count")
    return value


def validate_policy(data: dict[str, Any]) -> None:
    if set(data) != {
        "version",
        "scope_revision",
        "headers_revision",
        "max_requests",
        "max_peak_1s",
    }:
        raise ValueError("invalid policy fields")
    if count(data["version"]) != 1:
        raise ValueError("unsupported schema")
    for field in ("scope_revision", "headers_revision"):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", data[field]):
            raise ValueError("expected a non-secret revision label")
    count(data["max_requests"])
    count(data["max_peak_1s"])


def validate_counts(data: dict[str, Any]) -> None:
    fields = {
        "version",
        "run_sha256",
        "policy_sha256",
        "complete",
        "http_requests",
        "peak_1s",
        "scope_checked",
        "out_of_scope",
        "headers_checked",
        "header_failures",
    }
    if set(data) != fields or count(data["version"]) != 1 or type(data["complete"]) is not bool:
        raise ValueError("invalid summary")
    total = count(data["http_requests"])
    peak = count(data["peak_1s"])
    if peak > total or bool(peak) != bool(total):
        raise ValueError("inconsistent peak")
    for checked, failed in (
        ("scope_checked", "out_of_scope"),
        ("headers_checked", "header_failures"),
    ):
        if not count(data[failed]) <= count(data[checked]) <= total:
            raise ValueError("inconsistent counters")


def compare(value: int, maximum: int, complete: bool) -> str:
    if value > maximum:
        return OVER
    return WITHIN if complete else UNKNOWN


def audit(run_file: Path, policy_file: Path | None, summary_file: Path | None) -> dict[str, Any]:
    run, run_hash = read_object(run_file)
    if not isinstance(run.get("run_id"), str) or not run["run_id"].strip():
        raise ValueError("missing run identity")
    usage = run.get("llm_usage")
    llm = usage.get("requests") if isinstance(usage, dict) else None
    result: dict[str, Any] = {
        "mode": "offline_only",
        "source_authenticity": "unverified",
        "status": UNKNOWN,
        "reason": "missing_policy",
        "llm_requests": llm if type(llm) is int and llm >= 0 else None,
        "observed_http_requests": None,
        "observed_peak_1s": None,
        "checks": dict.fromkeys(CHECKS, UNKNOWN),
    }
    if policy_file is None:
        return result
    policy, policy_hash = read_object(policy_file)
    validate_policy(policy)
    if summary_file is None:
        result["reason"] = "missing_http_summary"
        return result

    data, _ = read_object(summary_file)
    validate_counts(data)
    if data["policy_sha256"] != policy_hash or data["run_sha256"] != run_hash:
        result["reason"] = "snapshot_mismatch"
        return result

    total, peak = data["http_requests"], data["peak_1s"]
    # Partial data can prove an excess, but cannot establish full compliance.
    complete = data["complete"] and run.get("status") in (
        "completed",
        "stopped",
        "failed",
        "interrupted",
    )
    checks = {
        "scope": compare(
            data["out_of_scope"], 0, complete and data["scope_checked"] == total and total > 0
        ),
        "required_headers": compare(
            data["header_failures"], 0, complete and data["headers_checked"] == total and total > 0
        ),
        "total_requests": compare(total, policy["max_requests"], complete),
        "peak_1s": compare(peak, policy["max_peak_1s"], complete),
    }
    status = OVER if OVER in checks.values() else UNKNOWN if UNKNOWN in checks.values() else WITHIN
    result.update(
        checks=checks,
        observed_http_requests=total,
        observed_peak_1s=peak,
        status=status,
        reason="insufficient_coverage" if status == UNKNOWN else "compared",
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    try:
        result = audit(args.run, args.policy, args.summary)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        sys.stdout.write('{"status":"unknown","reason":"invalid_or_unreadable_input"}\n')
        return 2
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return {WITHIN: 0, OVER: 1, UNKNOWN: 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
