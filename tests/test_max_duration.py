"""Tests for the --max-duration wall-clock limit."""

from __future__ import annotations

import importlib
import json
import sys
import types
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from agents import ModelSettings

import strix.tools.notes.tools as notes_tools
import strix.tools.todo.tools as todo_tools
from strix.config.settings import ActionApprovalSettings
from strix.core import hooks as hooks_module
from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.hooks import BudgetExceededError, DurationExceededError, ReportUsageHooks
from strix.report.state import ReportState
from strix.runtime import session_manager


if TYPE_CHECKING:
    from pathlib import Path


cli_main: Any = importlib.import_module("strix.interface.main")
cli_args: Any = importlib.import_module("strix.interface.cli_args")


def _stub_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli_main,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(max_local_copy_mb=1024)),
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("90s", 90.0), ("30m", 1800.0), ("2h", 7200.0), ("1.5h", 5400.0), (" 30M ", 1800.0)],
)
def test_parse_max_duration_units(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: float
) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(
        sys, "argv", ["strix", "-t", "https://test.com/", "-n", "--max-duration", raw]
    )

    assert cli_main.parse_arguments().max_duration_seconds == expected


def test_max_duration_defaults_to_none(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://test.com/", "-n"])

    assert cli_main.parse_arguments().max_duration_seconds is None


@pytest.mark.parametrize("raw", ["0s", "0.0h", "-5m", "30", "abc", "1d", "30 m", ""])
def test_parse_max_duration_rejects_bad_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], raw: str
) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(
        sys, "argv", ["strix", "-t", "https://test.com/", "-n", "--max-duration", raw]
    )

    with pytest.raises(SystemExit):
        cli_main.parse_arguments()

    assert "--max-duration" in capsys.readouterr().err


def test_max_duration_requires_non_interactive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(cli_args, "terminal_attached", lambda: True)
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://test.com/", "--max-duration", "30m"])

    with pytest.raises(SystemExit):
        cli_main.parse_arguments()

    assert "--max-duration only applies to headless runs" in capsys.readouterr().err


def _make_context(agent_id: str = "test-agent", parent_id: str | None = None) -> MagicMock:
    ctx: MagicMock = MagicMock()
    ctx.context = {"agent_id": agent_id, "parent_id": parent_id}
    ctx.usage = MagicMock()
    ctx.usage.requests = 1
    return ctx


def _age(hooks: ReportUsageHooks, elapsed: float) -> None:
    """Move the hook's start time into the past by ``elapsed`` seconds."""
    hooks._duration_started_at = hooks_module.time.monotonic() - elapsed


@pytest.mark.parametrize("bad", [0.0, -1.0, -0.01, float("inf"), float("nan")])
def test_invalid_max_duration_rejected(bad: float) -> None:
    with pytest.raises(ValueError, match="greater than 0"):
        ReportUsageHooks(model="test-model", max_duration_seconds=bad)


def test_duration_exceeded_error_is_a_budget_stop() -> None:
    err = DurationExceededError("test")
    assert isinstance(err, BudgetExceededError)
    assert isinstance(err, RuntimeError)


@pytest.mark.asyncio
async def test_no_limit_never_stops() -> None:
    hooks = ReportUsageHooks(model="test-model")
    state = MagicMock()
    state.get_total_llm_cost.return_value = 0.0
    items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(_make_context(), MagicMock(), None, items)
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())
    assert items == []


@pytest.mark.asyncio
async def test_below_first_band_does_not_warn() -> None:
    hooks = ReportUsageHooks(model="test-model", max_duration_seconds=100.0)
    _age(hooks, 69.9)
    items: list[Any] = []
    await hooks.on_llm_start(_make_context(), MagicMock(), None, items)
    assert items == []


@pytest.mark.parametrize(
    ("elapsed", "label"),
    [(70.0, "[NOTICE]"), (85.0, "[URGENT]"), (95.0, "[CRITICAL]")],
)
@pytest.mark.asyncio
async def test_duration_warning_bands_and_root_tool(elapsed: float, label: str) -> None:
    hooks = ReportUsageHooks(model="test-model", max_duration_seconds=100.0)
    _age(hooks, elapsed)
    items: list[Any] = []
    await hooks.on_llm_start(_make_context(parent_id=None), MagicMock(), None, items)
    assert len(items) == 1
    content = items[0]["content"]
    assert label in content
    assert "Scan time limit" in content
    assert "finish_scan" in content


@pytest.mark.asyncio
async def test_duration_warning_names_subagent_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_duration_seconds=100.0)
    _age(hooks, 91.0)
    items: list[Any] = []
    await hooks.on_llm_start(_make_context("child-1", "root-1"), MagicMock(), None, items)
    assert len(items) == 1
    content = items[0]["content"]
    assert "As a sub-agent" in content
    assert "agent_finish" in content


@pytest.mark.parametrize("elapsed", [60.0, 61.0])
@pytest.mark.asyncio
async def test_at_limit_stops_before_next_llm_call(elapsed: float) -> None:
    hooks = ReportUsageHooks(model="test-model", max_duration_seconds=60.0)
    _age(hooks, elapsed)
    items: list[Any] = []
    with pytest.raises(DurationExceededError, match="Scan time limit"):
        await hooks.on_llm_start(_make_context(), MagicMock(), None, items)
    assert items == []


@pytest.mark.parametrize("elapsed", [60.0, 65.0])
@pytest.mark.asyncio
async def test_at_limit_stops_after_model_response(elapsed: float) -> None:
    hooks = ReportUsageHooks(model="test-model", max_duration_seconds=60.0)
    state = MagicMock()
    state.get_total_llm_cost.return_value = 0.0
    _age(hooks, elapsed)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(DurationExceededError, match="Scan time limit"),
    ):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())
    state.record_sdk_usage.assert_called_once()


def _read_run_record(state: ReportState) -> dict[str, Any]:
    path = state.get_run_dir() / "run.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _wire_runner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)
    settings = types.SimpleNamespace(
        action_approvals=ActionApprovalSettings(),
        llm=types.SimpleNamespace(
            model="openai/gpt-4o",
            api_base=None,
            effort_models=[],
            model_connections={},
            reasoning_effort="high",
            force_required_tool_choice=False,
            parallel_tool_calls=False,
            timeout=300,
            prompt_cache=True,
            extra_headers=None,
            extra_body=None,
        ),
        runtime=types.SimpleNamespace(max_context_images=3),
        telemetry=types.SimpleNamespace(run_record_timings=False),
    )
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _s: None)
    monkeypatch.setattr(runner, "uses_chat_completions_tool_schema", lambda _m, _s: False)
    monkeypatch.setattr(runner, "supports_strict_tool_schemas", lambda _m, _b: False)
    monkeypatch.setattr(runner, "model_supports_images", lambda _m: False)
    monkeypatch.setattr(runner, "resolve_effort_models", lambda _m, _s: [])
    monkeypatch.setattr(runner, "check_same_provider", lambda *_a, **_k: None)
    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _d: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _d: None)

    async def _create_or_reuse(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"client": object(), "session": object(), "caido_client": None}

    async def _cleanup(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "build_root_task", lambda _c: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _c: {})
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_strix_agent", lambda **_k: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_k: lambda **_kk: object())
    monkeypatch.setattr(runner, "open_agent_session", lambda _root_id, _db: object())


@pytest.mark.asyncio
async def test_runner_records_duration_stop_in_run_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wire_runner(monkeypatch, tmp_path)
    state = ReportState(run_name="scan-test")
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)
    coordinator = AgentCoordinator()

    async def _root_hits_limit(**_kwargs: Any) -> Any:
        raise DurationExceededError("Scan time limit of 30s reached (elapsed 31s)")

    monkeypatch.setattr(runner, "run_agent_loop", _root_hits_limit)

    result = await runner.run_strix_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-test",
        image="img",
        coordinator=coordinator,
        max_duration_seconds=30.0,
    )

    assert result is None
    record = _read_run_record(state)
    assert record["max_duration_seconds"] == 30.0
    assert record["duration_limit_reached"] is True
    assert record["status"] == "stopped"
    assert state.scan_ended_exit_reason == "duration_exceeded"
    assert "stopped" in coordinator.statuses.values()
