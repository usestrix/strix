"""Keep the host paths authorized for a run separate from its editable report."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, cast

from rich.console import Console

from strix.report.writer import atomic_write_text


logger = logging.getLogger(__name__)
APPROVAL_DIR = Path.home() / ".strix" / "resume-mounts"


def _approval_path(run_dir: Path) -> Path:
    key = hashlib.sha256(str(run_dir.absolute()).encode()).hexdigest()
    return APPROVAL_DIR / f"{key}.json"


def mount_entries(
    sources: list[dict[str, Any]], files: list[dict[str, str]]
) -> list[dict[str, Any]]:
    # Resolve at approval time so redirecting a symlink cannot change the grant.
    # Hiding run records grants nothing, so it must not invalidate older approvals.
    return [
        {
            **{key: value for key, value in entry.items() if key != "hide_runs"},
            "source_path": str(Path(entry["source_path"]).expanduser().resolve()),
        }
        for entry in [*sources, *files]
    ]


def save_mounts(
    run_dir: Path, entries: list[dict[str, Any]], *, pending_files: bool = False
) -> None:
    record = {"entries": entries, "pending_files": pending_files}
    try:
        atomic_write_text(_approval_path(run_dir), json.dumps(record))
    except OSError as exc:
        # A read-only home must not prevent a fresh or explicitly confirmed scan.
        logger.warning("Could not save mount approvals for %s: %s", run_dir.name, exc)


def verify_mounts(
    run_dir: Path, entries: list[dict[str, Any]], *, interactive: bool, pending_files: bool
) -> None:
    if not entries:
        return
    try:
        data = json.loads(_approval_path(run_dir).read_text(encoding="utf-8"))
    except FileNotFoundError:
        approved: list[dict[str, Any]] = []
        unverified = entries
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read mount approvals: {exc}") from exc
    else:
        # Early approval files stored just the entries, with no deferred copies.
        record: dict[str, Any] = {"entries": data}
        if isinstance(data, dict):
            record = cast("dict[str, Any]", data)
        if not isinstance(record.get("entries"), list):
            raise TypeError("Cannot read mount approvals: invalid record")
        approved = record["entries"]
        unverified = [entry for entry in entries if entry not in approved]
        if not unverified:
            return
        # A legacy run may have restored its directories with --workspace-file,
        # or with a missing file. Only the deferred copies need a new decision.
        if not record.get("pending_files") or any("workspace_path" not in e for e in unverified):
            raise ValueError("refusing to mount paths that differ from the original run.")

    if not interactive or not _confirm_mounts(unverified):
        raise ValueError(
            "refusing to mount unverified host paths. Resume interactively to approve "
            "the paths or start a fresh run."
        )
    save_mounts(run_dir, [*approved, *unverified], pending_files=pending_files)


def _confirm_mounts(entries: list[dict[str, Any]]) -> bool:
    console = Console(markup=False, highlight=False)
    console.print("Check these unverified host paths before resuming:")
    for entry in entries:
        dest = entry.get("workspace_path") or f"/workspace/{entry['workspace_subdir']}"
        mode = "read-only" if entry.get("read_only") else "read-write"
        if "workspace_path" in entry:
            mode = "copy"
        console.print(f"  {entry['source_path']!a} -> {dest!a} ({mode})")
    try:
        return input("Allow these paths for this run? [y/N] ").strip().lower() in {"y", "yes"}
    except EOFError:
        return False
