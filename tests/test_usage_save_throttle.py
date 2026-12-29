"""Token usage is saved to disk at a bounded rate, not once per model reply."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING

import pytest
from agents.usage import Usage

from strix.report import state as state_module
from strix.report.state import ReportState


if TYPE_CHECKING:
    from pathlib import Path


def _usage() -> Usage:
    return Usage(requests=1, input_tokens=100, output_tokens=10, total_tokens=110)


def _saved_requests(state: ReportState) -> int:
    record = json.loads((state.get_run_dir() / "run.json").read_text(encoding="utf-8"))
    return int(record["llm_usage"]["requests"])


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    return ReportState(run_name="run-1")


def _count_writes(state: ReportState, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    writes: list[int] = []
    original = state._write_artifacts_now

    def counting() -> None:
        writes.append(1)
        original()

    monkeypatch.setattr(state, "_write_artifacts_now", counting)
    return writes


def test_a_burst_of_replies_writes_once_and_keeps_totals_in_memory(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    writes = _count_writes(state, monkeypatch)

    for _ in range(50):
        state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")

    assert len(writes) == 1
    assert _saved_requests(state) == 1
    assert state.get_total_llm_usage()["requests"] == 50


def test_the_next_save_of_any_kind_carries_the_latest_usage(state: ReportState) -> None:
    for _ in range(5):
        state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")

    state.cleanup()

    assert _saved_requests(state) == 5


def test_throttled_usage_is_flushed_once_the_interval_passes(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(state_module, "_USAGE_SAVE_MIN_INTERVAL", 0.05)
    monkeypatch.setattr(state_module, "_USAGE_SAVE_COST_MULTIPLE", 0.0)
    writes = _count_writes(state, monkeypatch)

    async def burst() -> None:
        for _ in range(20):
            state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")
        assert len(writes) == 1
        await asyncio.sleep(0.2)

    asyncio.run(burst())

    assert len(writes) == 2
    assert _saved_requests(state) == 20


def test_a_slow_save_widens_the_interval(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(state_module, "_USAGE_SAVE_MIN_INTERVAL", 0.0)
    writes = _count_writes(state, monkeypatch)
    state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")
    state._last_save_seconds = 60.0

    state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")

    assert len(writes) == 1


def test_an_immediate_save_cancels_the_deferred_one(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(state_module, "_USAGE_SAVE_MIN_INTERVAL", 0.05)
    monkeypatch.setattr(state_module, "_USAGE_SAVE_COST_MULTIPLE", 0.0)
    writes = _count_writes(state, monkeypatch)

    async def scenario() -> None:
        state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")
        state.record_sdk_usage(agent_id="agent", usage=_usage(), model="unknown")
        state.save_run_data()
        await asyncio.sleep(0.2)

    asyncio.run(scenario())

    assert len(writes) == 2
    assert _saved_requests(state) == 2
