"""A resumed CLI run must tell the agent about the directory it mounted.

``build_root_task`` writes the "Working Directory" block from
``scan_config["workspace_mount"]`` and ``scan_config["workspace_subdir"]``. A
resume restores both onto ``args`` and mounts the directory, so a config that
drops them leaves the agent reading that no working directory was provided while
its sandbox has one.
"""

from __future__ import annotations

import importlib
import json
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock

import pytest

from strix.core.inputs import build_root_task
from strix.interface.cli import build_headless_scan_config


if TYPE_CHECKING:
    from pathlib import Path


cli_main: Any = importlib.import_module("strix.interface.main")
cli: Any = importlib.import_module("strix.interface.cli")


_NO_WORKSPACE_SENTENCE = "No scan target and no working directory were provided"


def _stub_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli_main,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(max_local_copy_mb=1024)),
    )


def _write_run_record(runs_dir: Path, run_name: str, record: dict[str, Any]) -> None:
    """Write a resumable run: its record plus the agent snapshot resume needs."""
    run_dir = runs_dir / run_name
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    state_dir = run_dir / ".state"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "agents.json").write_text("{}", encoding="utf-8")


def _patch_headless_launch(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """Keep ``run_cli`` off Docker, the LLM and the real signal/atexit hooks."""
    scan = AsyncMock()
    monkeypatch.setattr(cli, "run_strix_scan", scan)
    monkeypatch.setattr(cli, "_resolve_sandbox_image", lambda: "strix-test-image")
    monkeypatch.setattr(cli.session_manager, "cleanup", AsyncMock())
    monkeypatch.setattr(cli.atexit, "register", lambda *_: None)
    monkeypatch.setattr(cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(cli, "set_global_report_state", lambda _: None)
    return scan


@pytest.mark.asyncio
async def test_resumed_cli_run_tells_the_agent_where_the_working_directory_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The prompt names the directory the resumed sandbox mounts."""
    work = tmp_path / "project"
    work.mkdir()
    monkeypatch.chdir(tmp_path)
    _write_run_record(
        tmp_path / "strix_runs",
        "pentest_abcd",
        {
            "run_name": "pentest_abcd",
            "targets_info": [],
            "local_sources": [],
            "workspace_mount": str(work),
            "instruction": "audit the auth flow",
            "scan_mode": "deep",
        },
    )
    _stub_settings(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["strix", "--resume", "pentest_abcd"])
    scan = _patch_headless_launch(monkeypatch)

    args = cli_main.parse_arguments()
    # The resume restored the mount, so the sandbox gets it.
    assert args.workspace_mount == str(work)

    await cli.run_cli(args)

    scan_config = scan.call_args.kwargs["scan_config"]
    task = build_root_task(scan_config)

    assert "Working Directory:" in task
    assert str(work) in task
    assert "/workspace/project" in task
    assert _NO_WORKSPACE_SENTENCE not in task


@pytest.mark.asyncio
async def test_resumed_run_without_a_working_directory_still_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: with no mount there is no block and the task says so."""
    monkeypatch.chdir(tmp_path)
    _write_run_record(
        tmp_path / "strix_runs",
        "pentest_abcd",
        {
            "run_name": "pentest_abcd",
            "targets_info": [],
            "local_sources": [],
            "workspace_mount": None,
            "instruction": "audit the auth flow",
            "user_instruction": "audit the auth flow",
            "scan_mode": "deep",
        },
    )
    _stub_settings(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["strix", "--resume", "pentest_abcd"])
    scan = _patch_headless_launch(monkeypatch)

    args = cli_main.parse_arguments()
    assert not getattr(args, "workspace_mount", None)

    await cli.run_cli(args)

    task = build_root_task(scan.call_args.kwargs["scan_config"])

    assert "Working Directory:" not in task
    assert _NO_WORKSPACE_SENTENCE in task


def test_headless_config_carries_the_restored_workspace_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The config keeps the mount and its subdir as the resume restored them."""
    work = tmp_path / "project"
    work.mkdir()
    monkeypatch.chdir(tmp_path)
    _write_run_record(
        tmp_path / "strix_runs",
        "pentest_abcd",
        {
            "run_name": "pentest_abcd",
            "targets_info": [],
            "local_sources": [],
            "workspace_mount": str(work),
            "instruction": "audit the auth flow",
            "scan_mode": "deep",
        },
    )
    _stub_settings(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["strix", "--resume", "pentest_abcd"])

    args = cli_main.parse_arguments()
    scan_config = build_headless_scan_config(args)

    # The same values the resume validated and mounted, not a re-derived guess.
    assert scan_config["workspace_mount"] == args.workspace_mount == str(work)
    assert scan_config["workspace_subdir"] == args.workspace_subdir == "project"
