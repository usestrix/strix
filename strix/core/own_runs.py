"""Which scans amberowl itself started here, kept outside of their folders.

A folder of code under test can contain a made-up scan. Continuing one hands its folders,
accounts and secret sources to agents that follow its instructions, so the web GUI only
continues scans that this user started, with the settings they were started with.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

OWN_RUNS_DIR = Path.home() / ".strix" / "started"
# What decides about targets, access to this computer and what the agents are told.
_SETTINGS = (
    "start_time",
    "targets_info",
    "local_sources",
    "instruction",
    "user_instruction",
    "workspace_mount",
    "workspace_files",
    "auth_profile_paths",
    "secret_specs",
    "retest_path",
    "rate_limit",
    "hard_scope",
    "scope_allow",
    "scope_passage",
    "scan_mode",
    "skills",
    "diff_scope",
)


def _digest(record: dict[str, Any]) -> str:
    settings = {name: record.get(name) for name in _SETTINGS}
    if record.get("all_ports"):
        # These two only when set, so that scans from before them can still be continued.
        settings["all_ports"] = True
    if record.get("check_levels"):
        settings["check_levels"] = record["check_levels"]
    text = json.dumps(settings, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _path(run_dir: Path) -> Path:
    place = str(run_dir.resolve()).encode("utf-8", "surrogateescape")
    return OWN_RUNS_DIR / hashlib.sha256(place).hexdigest()


def remember_run(run_dir: Path, record: dict[str, Any]) -> None:
    """Note the settings of a scan that starts or goes on now."""
    try:
        OWN_RUNS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        _path(run_dir).write_text(_digest(record), encoding="ascii")
    except OSError:
        # The scan itself works without it. It can only not be continued in the web GUI.
        logger.warning("could not note the scan %s", run_dir.name, exc_info=True)


def is_own_run(run_dir: Path, record: dict[str, Any]) -> bool:
    """Whether amberowl started this scan here, with exactly these settings."""
    try:
        return _path(run_dir).read_text(encoding="ascii") == _digest(record)
    except (OSError, UnicodeDecodeError):
        return False


__all__ = ["is_own_run", "remember_run"]
