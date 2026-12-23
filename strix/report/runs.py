# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Summaries of the runs of the current folder, for pickers and listings."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path, runs_base_dir, runtime_state_dir, stored_run_dirs


if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class RunSummary:
    run_name: str
    target: str
    started_at: str
    ended_at: str
    status: str
    findings: int
    resumable: bool
    title: str = ""


def list_run_summaries(*, cwd: Path | None = None) -> list[RunSummary]:
    """Every run with a run.json, newest activity first (run.json mtime)."""
    rows: list[tuple[float, RunSummary]] = []
    for child in stored_run_dirs(runs_base_dir(cwd=cwd)):
        record_path = run_record_path(child)
        try:
            modified = record_path.stat().st_mtime
        except OSError:
            continue
        rows.append((modified, _summarize(child, _load_json(record_path, default={}))))
    rows.sort(key=lambda row: (row[0], row[1].run_name), reverse=True)
    return [summary for _, summary in rows]


def _summarize(run_dir: Path, record: Any) -> RunSummary:
    if not isinstance(record, dict):
        record = {}
    findings = _load_json(run_dir / "vulnerabilities.json", default=[])
    return RunSummary(
        run_name=run_dir.name,
        target=_describe_target(record),
        started_at=str(record.get("start_time") or ""),
        ended_at=str(record.get("end_time") or ""),
        status=str(record.get("status") or "unknown"),
        findings=len(findings) if isinstance(findings, list) else 0,
        resumable=(runtime_state_dir(run_dir) / "agents.json").is_file(),
        title=_title(record, findings),
    )


_MAX_BYTES = 50 * 1024 * 1024
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _title(record: dict[str, Any], findings: Any) -> str:
    """The instruction's first line, else the most severe finding's title, shortened."""
    instruction = str(record.get("user_instruction") or record.get("instruction") or "").strip()
    if instruction:
        return instruction.splitlines()[0]
    found = [f for f in findings if isinstance(f, dict)] if isinstance(findings, list) else []
    worst = min(found, key=lambda f: _SEVERITY_RANK.get(str(f.get("severity")), 4), default={})
    return re.split(r" via | on | \(", str(worst.get("title") or ""))[0]


def _describe_target(record: dict[str, Any]) -> str:
    targets = record.get("targets_info")
    originals = [
        str(entry["original"])
        for entry in (targets if isinstance(targets, list) else [])
        if isinstance(entry, dict) and entry.get("original")
    ]
    if originals:
        if len(originals) == 1:
            return originals[0]
        return f"{originals[0]} +{len(originals) - 1} more"
    mount = record.get("workspace_mount")
    if isinstance(mount, str) and mount:
        return f"{mount} (workspace)"
    instruction = str(record.get("user_instruction") or record.get("instruction") or "").strip()
    return instruction.splitlines()[0] if instruction else ""


def _load_json(path: Path, *, default: Any) -> Any:
    """One damaged or planted file must not take the list of all runs away."""
    try:
        if not path.is_file() or path.stat().st_size > _MAX_BYTES:
            return default
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return default


__all__ = ["RunSummary", "list_run_summaries"]
