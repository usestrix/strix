# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Run directory path helpers."""

from __future__ import annotations

import contextlib
from pathlib import Path


RUNS_DIR_NAME = "amberowl_runs"
# Where scans were stored before the fork had its own name. Read, never created.
OLD_RUNS_DIR_NAME = "strix_runs"
RUNTIME_STATE_DIR_NAME = ".state"
RUN_RECORD_FILENAME = "run.json"


def current_folder() -> str:
    """The folder that scans belong to, or "" after someone removed it."""
    try:
        return str(Path.cwd())
    except FileNotFoundError:
        return ""


def run_dir_for(run_name: str, *, cwd: Path | None = None) -> Path:
    """The directory of a run: the old folder only for a run that is already there."""
    base = cwd or Path.cwd()
    run_dir = base / RUNS_DIR_NAME / run_name
    old = base / OLD_RUNS_DIR_NAME / run_name
    stored_there = run_record_path(old).is_file() and not run_record_path(run_dir).is_file()
    return old if stored_there else run_dir


def shown_run_dir(run_name: str) -> str:
    """The directory of a run as people type it, from the current folder."""
    return run_dir_for(run_name).relative_to(Path.cwd()).as_posix()


def create_run_dir(run_dir: Path) -> None:
    """Create it, and keep git and source uploads away from the folder it is in.

    Scans are often started inside a project, and findings must not end up in its history.
    """
    run_dir.mkdir(parents=True, exist_ok=True)
    ignore = run_dir.parent / ".gitignore"
    if run_dir.parent.name == RUNS_DIR_NAME and not ignore.exists():
        ignore.write_text("*\n", encoding="utf-8")


def runtime_state_dir(run_dir: Path) -> Path:
    return run_dir / RUNTIME_STATE_DIR_NAME


def run_record_path(run_dir: Path) -> Path:
    return run_dir / RUN_RECORD_FILENAME


def runs_base_dir(*, cwd: Path | None = None) -> Path:
    base = cwd or Path.cwd()
    return base / RUNS_DIR_NAME


def with_old_folder(base: Path) -> list[Path]:
    """This folder of runs and, if it has one, the other one next to it."""
    names = (RUNS_DIR_NAME, OLD_RUNS_DIR_NAME)
    return [base.parent / name for name in names] if base.name in names else [base]


def stored_run_dirs(base: Path) -> list[Path]:
    """Every run with a record, from both folders. A name in both means the new one."""
    found: dict[str, Path] = {}
    for folder in with_old_folder(base):
        if folder.is_dir():
            for child in folder.iterdir():
                with contextlib.suppress(OSError):  # not ours to read, or gone meanwhile
                    if run_record_path(child).is_file():
                        found.setdefault(child.name, child)
    return list(found.values())


def latest_run_dir(*, cwd: Path | None = None) -> Path | None:
    candidates = stored_run_dirs(runs_base_dir(cwd=cwd))
    if not candidates:
        return None
    # run.json is rewritten on status/end changes, so its mtime tracks activity
    # more reliably than the directory mtime (a live run sorts to the top).
    return max(candidates, key=lambda child: run_record_path(child).stat().st_mtime)
