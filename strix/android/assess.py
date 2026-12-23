"""Orchestrate a single Android assessment without starting the agent sandbox."""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast
from uuid import uuid4

from strix.android import worker
from strix.android.apk import inspect_apk, snapshot
from strix.android.static import Stage, inspect_source
from strix.core.paths import run_dir_for
from strix.report.sarif import write_sarif
from strix.report.writer import (
    atomic_write_text,
    write_executive_report,
    write_run_record,
    write_vulnerabilities,
)


def submit_device(apk: Path, stage: Stage) -> dict[str, Any]:
    result = worker.initial_result()
    metadata = stage.metadata
    package = metadata.get("manifests", {}).get("AndroidManifest.xml", {}).get("package")
    if (
        not metadata.get("signature_verified")
        or not package
        or not worker.PACKAGE.fullmatch(package)
    ):
        result["errors"].append(
            "Device checks need a verified, readable APK with an application ID."
        )
        return result
    remote = os.environ.get("STRIX_ANDROID_WORKER")
    if not remote:
        return worker.run_device(apk, package)
    # Only an SSH config alias and validated identifiers cross the remote-shell boundary.
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", remote):
        raise ValueError("STRIX_ANDROID_WORKER must be an SSH config host alias")
    digest = metadata["sha256"]
    with apk.open("rb") as stream:
        proc = subprocess.run(  # noqa: S603 -- validated SSH alias and identifiers
            [  # noqa: S607
                "ssh",
                "-T",
                "-oBatchMode=yes",
                "-oConnectTimeout=10",
                "--",
                remote,
                "strix-android-worker",
                package,
                digest,
            ],
            stdin=stream,
            capture_output=True,
            timeout=960,
            check=False,
        )
    if proc.returncode:
        raise ValueError(
            f"Remote Android worker failed: {proc.stderr.decode(errors='replace')[-600:]}"
        )
    raw = json.loads(proc.stdout)
    if not isinstance(raw, dict):
        raise TypeError("Invalid Android worker reply")
    reply = cast("dict[str, Any]", raw)
    if (
        reply.get("sha256") != digest
        or reply.get("profile") != worker.PROFILE
        or reply.get("status") not in ("not_run", "incomplete", "completed")
        or not isinstance(reply.get("errors"), list)
    ):
        raise ValueError("Invalid or mismatched Android worker reply")
    if reply["status"] == "completed" and (
        reply.get("cleanup") != "removed"
        or reply.get("errors")
        or reply.get("checks")
        != {
            "boot": "passed",
            "install": "passed",
            "launch": "passed",
            "permissions": "observed",
            "crash_sample": "observed",
        }
    ):
        raise ValueError("Worker reported completion without completing the device profile")
    return reply


def compare(stages: dict[str, Stage]) -> list[str]:
    if "apk" not in stages or "source" not in stages:
        return []
    artifact = {
        o.rule: o.value for o in stages["apk"].observations if o.path == "AndroidManifest.xml"
    }
    comparisons: list[str] = []
    for obs in stages["source"].observations:
        rule = "debuggable" if obs.rule == "Gradle debuggable declaration" else obs.rule
        if rule in artifact:
            comparisons.append(
                f"{obs.path}:{obs.line} declares {rule}={obs.value}; "
                f"packaged manifest: {artifact[rule]}."
            )
    return comparisons


def publish(
    folder: Path,
    record: dict[str, Any],
    stages: dict[str, Stage],
    device: dict[str, Any],
    status: str,
) -> list[dict[str, Any]]:
    lines = [
        f"## Android baseline: {status}",
        "",
        "Profile: android-baseline-v1. Source declarations are unmerged; "
        "the supplied checkout's build provenance is unverified.",
    ]
    findings: list[dict[str, Any]] = []
    for origin, stage in stages.items():
        lines.extend(["", f"### {origin.upper()}"])
        if origin == "apk":
            meta = stage.metadata
            app = meta.get("manifests", {}).get("AndroidManifest.xml", {})
            lines.extend(
                [
                    f"- Package: {app.get('package', 'unknown')}",
                    f"- APK SHA-256: {meta.get('sha256', 'unavailable')}",
                    f"- Signature verified: {meta.get('signature_verified', 'not checked')}",
                ]
            )
        for obs in stage.observations:
            location = obs.path if obs.line is None else f"{obs.path}:{obs.line}"
            evidence = f"{location}: {obs.rule} = {obs.value}"
            lines.append(f"- {evidence}")
            if obs.severity:
                findings.append(
                    {
                        "id": f"vuln-{len(findings) + 1:04}",
                        "title": f"{origin.upper()}: {obs.rule} = {obs.value}",
                        "severity": obs.severity,
                        "timestamp": record["start_time"],
                        "target": origin,
                        "description": evidence,
                        "remediation_steps": obs.advice,
                        "code_locations": [{"file": obs.path, "start_line": obs.line}]
                        if obs.line
                        else [],
                    }
                )
        lines.extend(f"- Incomplete: {error}" for error in stage.errors)
    comparisons = compare(stages)
    if comparisons:
        lines.extend(["", "### Source and packaged settings", *comparisons])
    lines.extend(["", f"### Device: {device['status']}", *device.get("errors", [])])
    lines.extend(f"- {k}: {v}" for k, v in device.get("checks", {}).items())
    lines.append("\nSee `android/assessment.json` for metadata and individual check results.")
    assessment = {
        "profile": "android-baseline-v1",
        "status": status,
        "stages": {k: asdict(v) for k, v in stages.items()},
        "comparisons": comparisons,
        "device": device,
    }
    atomic_write_text(folder / "android" / "assessment.json", json.dumps(assessment, indent=2))
    write_executive_report(folder, "\n".join(lines))
    write_vulnerabilities(folder, findings, set())
    write_sarif(folder, findings)
    write_run_record(
        folder,
        {
            **record,
            "status": status,
            "end_time": datetime.now(UTC).isoformat() if status != "running" else None,
        },
    )
    return findings


def run_assessment(
    targets: list[dict[str, Any]], mode: str
) -> tuple[Path, str, list[dict[str, Any]]]:
    folder = run_dir_for(f"android_{uuid4().hex[:12]}")
    folder.mkdir(parents=True)
    record = {
        "run_name": folder.name,
        "targets_info": targets,
        "scan_mode": f"android-{mode}",
        "start_time": datetime.now(UTC).isoformat(),
    }
    stages: dict[str, Stage] = {}
    device: dict[str, Any] = (
        worker.initial_result() if mode == "both" else {"status": "not_requested"}
    )
    with TemporaryDirectory() as temp:
        staged = Path(temp) / "app.apk"
        for target in targets:
            path = Path(target["details"]["target_path"])
            origin = "apk" if target["type"] == "android_apk" else "source"
            stage = stages[origin] = Stage()
            try:
                if origin == "apk":
                    stage.metadata["sha256"] = snapshot(path, staged)
                    inspect_apk(staged, stage)
                else:
                    inspect_source(path, stage)
            except (OSError, ValueError, OverflowError) as exc:
                stage.errors.append(str(exc))
        if mode == "both":
            # Checkpoint before reaching out to the worker. A worker outage must
            # not discard the local source and APK evidence.
            publish(folder, record, stages, device, "running")
            try:
                device = submit_device(staged, stages["apk"])
            except (OSError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
                device["errors"].append(str(exc))
            except KeyboardInterrupt:
                device["errors"].append(
                    "Interrupted during device checks; device completion is unconfirmed."
                )
                publish(folder, record, stages, device, "interrupted")
                raise
    complete = not any(s.errors for s in stages.values()) and device["status"] in {
        "not_requested",
        "completed",
    }
    status = "completed" if complete else "incomplete"
    return folder, status, publish(folder, record, stages, device, status)
