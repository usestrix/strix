"""Resuming agents after finish_scan must reopen run status and timing."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core.agents import AgentCoordinator
from strix.interface.viewer.transcript import read_run_summary
from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import read_run_record
from strix.tools.finish.tool import finish_scan


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="test-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


async def _finish_scan(coordinator: AgentCoordinator, agent_id: str = "root") -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": agent_id, "parent_id": None},
        tool_name="finish_scan",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    fields = ("executive_summary", "methodology", "technical_analysis", "recommendations")
    raw: str = await finish_scan.on_invoke_tool(ctx, json.dumps(dict.fromkeys(fields, "x")))
    parsed: dict[str, Any] = json.loads(raw)
    return parsed


@pytest.mark.asyncio
async def test_resuming_root_after_premature_finish_reopens_status_and_timer(
    report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.attach_runtime("root", resumable=True)
    await coordinator.set_status("child", "stopped", error="rate limited")

    finished = await _finish_scan(coordinator)
    assert finished["scan_completed"] is True
    first_end = report_state.run_record["end_time"]
    assert report_state.run_record["status"] == "completed"
    assert isinstance(first_end, str)
    assert read_run_summary(report_state.get_run_dir())["finished"] is True

    assert await coordinator.send(
        "root",
        {"from": "user", "content": "The limit cleared; continue.", "type": "instruction"},
    )
    await coordinator.mark_running("root")

    assert coordinator.statuses["root"] == "running"
    assert report_state.run_record["status"] == "running"
    assert report_state.run_record["end_time"] is None
    assert report_state.end_time is None
    persisted = read_run_record(report_state.get_run_dir())
    assert persisted["status"] == "running"
    assert persisted["end_time"] is None
    assert persisted["start_time"] == report_state.run_record["start_time"]
    assert read_run_summary(report_state.get_run_dir())["finished"] is False

    await asyncio.sleep(0.01)
    finished_again = await _finish_scan(coordinator)
    assert finished_again["scan_completed"] is True
    second_end = report_state.run_record["end_time"]
    assert isinstance(second_end, str)
    assert datetime.fromisoformat(second_end) > datetime.fromisoformat(first_end)


@pytest.mark.asyncio
async def test_resuming_subagent_after_premature_finish_reopens_run_accounting(
    report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.attach_runtime("child", resumable=True)
    await coordinator.set_status("child", "failed", error="rate limited")

    finished = await _finish_scan(coordinator)
    assert finished["scan_completed"] is True
    assert report_state.run_record["status"] == "completed"

    assert await coordinator.send(
        "child",
        {"from": "user", "content": "Continue the recon.", "type": "instruction"},
    )
    await coordinator.mark_running("child")

    assert coordinator.statuses["child"] == "running"
    assert report_state.run_record["status"] == "running"
    assert report_state.run_record["end_time"] is None
    assert read_run_record(report_state.get_run_dir())["status"] == "running"


@pytest.mark.asyncio
async def test_genuine_completion_stays_completed_and_keeps_end_time(
    report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.set_status("child", "completed")

    finished = await _finish_scan(coordinator)
    assert finished["scan_completed"] is True
    end_time = report_state.run_record["end_time"]
    assert report_state.run_record["status"] == "completed"
    assert isinstance(end_time, str)

    report_state.cleanup(status="stopped")
    report_state.save_run_data(status="failed")

    assert report_state.run_record["status"] == "completed"
    assert report_state.run_record["end_time"] == end_time
    persisted = read_run_record(report_state.get_run_dir())
    assert persisted["status"] == "completed"
    assert persisted["end_time"] == end_time
    assert read_run_summary(report_state.get_run_dir())["finished"] is True
