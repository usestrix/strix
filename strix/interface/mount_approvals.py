"""Keep the host paths authorized for a run separate from its editable report."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from rich.console import Console

from strix.report.writer import atomic_write_text


APPROVAL_DIR = Path.home() / ".strix" / "resume-mounts"


def _approval_path(run_dir: Path) -> Path:
    key = hashlib.sha256(str(run_dir.absolute()).encode()).hexdigest()
    return APPROVAL_DIR / f"{key}.json"


def mount_entries(
    sources: list[dict[str, Any]], files: list[dict[str, str]]
) -> list[dict[str, Any]]:
    # Resolve at approval time so redirecting a symlink cannot change the grant.
    return [
        {**entry, "source_path": str(Path(entry["source_path"]).expanduser().resolve())}
        for entry in [*sources, *files]
    ]


def save_mounts(run_dir: Path, entries: list[dict[str, Any]]) -> None:
    try:
        atomic_write_text(_approval_path(run_dir), json.dumps(entries))
    except OSError as exc:
        raise ValueError(f"Could not save mount approvals for {run_dir.name}: {exc}") from exc


def verify_mounts(run_dir: Path, entries: list[dict[str, Any]], *, interactive: bool) -> None:
    if not entries:
        return
    try:
        approved = json.loads(_approval_path(run_dir).read_text(encoding="utf-8"))
    except FileNotFoundError:
        # Runs created before host-side approvals need a one-time decision.
        if interactive and _confirm_mounts(entries):
            save_mounts(run_dir, entries)
            return
        raise ValueError(
            "refusing to mount unverified host paths. Resume interactively to approve "
            "the paths or start a fresh run."
        ) from None
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read mount approvals: {exc}") from exc

    # Deleted workspace files can drop out, but no source, destination or access
    # mode may be added by changing run.json.
    if not isinstance(approved, list) or any(entry not in approved for entry in entries):
        raise ValueError("refusing to mount paths that differ from the original run.")


def _confirm_mounts(entries: list[dict[str, Any]]) -> bool:
    console = Console(markup=False, highlight=False)
    console.print("This run has no saved mount approvals. Check each host path before resuming:")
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
