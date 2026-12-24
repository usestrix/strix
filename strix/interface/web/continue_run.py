"""Continue a stored scan from the start page.

The folder can be code under test, so a record in it may be planted. Only a scan that
amberowl started here goes on, and someone sees before what it uses again.
"""

from __future__ import annotations

import argparse
import copy
import json
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.own_runs import is_own_run
from strix.core.paths import (
    RUN_RECORD_FILENAME,
    current_folder,
    runs_base_dir,
    runtime_state_dir,
    stored_run_dirs,
)
from strix.core.retest import as_list, as_mapping
from strix.core.secrets_vault import get_vault
from strix.interface.cli_args import ResumeError, load_resume_state


if TYPE_CHECKING:
    from collections.abc import Iterable

_CLONES = "strix_repos"
# The next step of an agent that had stopped. One that was working goes on by itself.
_GO_ON = "Continue where you stopped."
# What a scan brings along itself. Values of the start page or the command line would win.
# An enforced scope and a lower rate limit from the command line stay: they only restrict.
_OF_THE_SCAN: dict[str, Any] = {
    "targets_info": [],
    "instruction": None,
    "user_instruction": None,
    "skills": [],
    "workspace_files": [],
    "auth_profile_paths": [],
    "auth_profiles": [],
    "secret_specs": [],
    "scope_allow": [],
    "scope_passage": [],
    "rate_limit": None,
    "report_language": None,
    "cvss_version": None,
    "check_plan": None,
    "fresh_rules": False,
    "all_ports": False,
    "check_levels": {},
    "retest_source": None,
    "retest_path": None,
    "scan_mode": "deep",
    "chosen_name": "",
}


def _read(path: Path) -> dict[str, Any]:
    try:
        content = as_mapping(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"{path.name} of this scan cannot be read") from error
    if content is None:
        raise ValueError(f"{path.name} of this scan cannot be read")
    return content


def _texts(values: Iterable[Any]) -> list[str]:
    return [str(value) for value in values if value]


def _details(target: dict[str, Any]) -> dict[str, Any]:
    return as_mapping(target.get("details")) or {}


def _is_our_clone(path: str, name: str) -> bool:
    ours = Path(tempfile.gettempdir()).resolve() / _CLONES / name
    return Path(path).resolve().is_relative_to(ours)


def own_run(name: str, otherwise: str) -> tuple[Path, dict[str, Any]]:
    """The folder and record of a stored scan that amberowl started here."""
    run_dir = {path.name: path for path in stored_run_dirs(runs_base_dir())}.get(name)
    if run_dir is None:
        raise ValueError("There is no such scan in this folder")
    state_dir = runtime_state_dir(run_dir)
    # Both are written while the scan runs, and must not lead out of this folder.
    if state_dir.resolve() != Path.cwd().resolve() / run_dir.parent.name / name / state_dir.name:
        raise ValueError("The folder of this scan is a link to another place")
    record = _read(run_dir / RUN_RECORD_FILENAME)
    if not is_own_run(run_dir, record):
        raise ValueError(
            "amberowl did not note that it started this scan here, or its settings were changed. "
            f"If you trust it, {otherwise}"
        )
    return run_dir, record


def _checked(name: str) -> tuple[Path, dict[str, Any]]:
    """The folder and record of a stored scan that can go on."""
    run_dir, record = own_run(name, f"continue it in the terminal with --resume {name}")
    state_dir = runtime_state_dir(run_dir)
    if record.get("status") == "completed":
        raise ValueError("This scan is completed. Set up a new one instead")
    if not (state_dir / "agents.json").is_file():
        raise ValueError("This scan ended before its first agent started. Set up a new one")
    targets = [as_mapping(target) for target in as_list(record.get("targets_info"))]
    if (
        record.get("workspace_mount")
        or not targets
        or not all(target and target.get("original") for target in targets)
    ):
        raise ValueError("This scan has no targets. Continue it in the terminal with --resume")
    for target in filter(None, targets):
        clone = _details(target).get("cloned_repo_path")
        if clone and not _is_our_clone(str(clone), name):
            raise ValueError("The copied repository of this scan is not where amberowl puts it")
    return run_dir, record


def describe(name: str) -> dict[str, Any]:
    """What someone has to see before this scan goes on."""
    # Before the scan is read: a change in between must not go unnoticed at the start.
    folder = current_folder()
    _, record = _checked(name)
    targets = [target for item in as_list(record["targets_info"]) if (target := as_mapping(item))]
    usage = as_mapping(record.get("llm_usage")) or {}
    cost = usage.get("cost")
    files = [as_mapping(item) or {} for item in as_list(record.get("workspace_files"))]
    vault = get_vault()
    return {
        "name": name,
        "folder": folder,
        "targets": [
            vault.mask(text) for text in _texts(target.get("original") for target in targets)
        ],
        "folders": _texts(
            _details(target).get("target_path")
            for target in targets
            if target.get("type") == "local_code"
        ),
        "files": _texts([*(file.get("source_path") for file in files), record.get("retest_path")]),
        "accounts": _texts(as_list(record.get("auth_profile_paths"))),
        "secrets": _texts(as_list(record.get("secret_specs"))),
        "hard_scope": bool(record.get("hard_scope")),
        "scope_allow": _texts(as_list(record.get("scope_allow"))),
        "scope_passage": _texts(as_list(record.get("scope_passage"))),
        "rate_limit": record.get("rate_limit"),
        "scan_mode": str(record.get("scan_mode") or ""),
        "brief": vault.mask(str(record.get("user_instruction") or "")),
        "spent": float(cost) if isinstance(cost, int | float) else 0.0,
    }


def continued_args(args: argparse.Namespace, name: str) -> argparse.Namespace:
    """The options of the stored scan. Those given are left alone, also after an error."""
    run_dir, _ = _checked(name)
    options = copy.deepcopy(_OF_THE_SCAN)
    continued = argparse.Namespace(**{**vars(args), **options, "resume": name})
    vault = get_vault()
    before = vault.snapshot()
    try:
        load_resume_state(continued)
        agents = _read(runtime_state_dir(run_dir) / "agents.json")
    except ResumeError as error:
        vault.restore(before)
        raise ValueError(str(error).removeprefix(f"--resume {name}: ")) from error
    except Exception:
        vault.restore(before)
        raise
    rates = (getattr(args, "rate_limit", None), continued.rate_limit)
    continued.rate_limit = min((rate for rate in rates if rate is not None), default=None)
    parents = as_mapping(agents.get("parent_of")) or {}
    statuses = as_mapping(agents.get("statuses")) or {}
    root = next((agent for agent in statuses if not parents.get(agent)), "")
    continued.user_explicit_instruction = None if statuses.get(root) == "running" else _GO_ON
    return continued


__all__ = ["continued_args", "describe", "own_run"]
