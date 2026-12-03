"""run.json records why a run ended, for consumers that only read the file."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import pytest

from strix.core import runner
from strix.report.state import ReportState, set_global_report_state
from strix.telemetry import posthog, scarf


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="exit-reason-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _written_record(report_state: ReportState) -> dict[str, Any]:
    return json.loads((report_state.get_run_dir() / "run.json").read_text(encoding="utf-8"))


def _silence_beacons(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(posthog, "_send", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(scarf, "_send", lambda *_args, **_kwargs: True)


def test_budget_stop_writes_exit_reason(
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _silence_beacons(monkeypatch)
    # The runner notes the reason where the budget error surfaces; main.py then
    # writes the terminal record.
    runner._note_exit_reason("budget_exceeded")
    report_state.cleanup(status="stopped")

    record = _written_record(report_state)
    assert record["status"] == "stopped"
    assert record["exit_reason"] == "budget_exceeded"


def test_finish_tool_writes_completed_run_with_reason(
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _silence_beacons(monkeypatch)
    report_state.update_scan_final_fields(
        executive_summary="summary",
        methodology="method",
        technical_analysis="analysis",
        recommendations="fix it",
    )

    record = _written_record(report_state)
    assert record["status"] == "completed"
    assert record["exit_reason"] == "finished_by_tool"
    assert "error_type" not in record


def test_unhandled_error_records_class_name_only(
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _silence_beacons(monkeypatch)

    class ModelConnectionError(RuntimeError):
        pass

    secret = uuid4().hex
    exc = ModelConnectionError(f"upstream refused: {secret}")
    runner._note_exit_reason("error")
    runner._note_error_type(type(exc).__name__)
    report_state.cleanup(status="failed")

    raw = (report_state.get_run_dir() / "run.json").read_text(encoding="utf-8")
    record = json.loads(raw)
    assert record["status"] == "failed"
    assert record["exit_reason"] == "error"
    assert record["error_type"] == "ModelConnectionError"
    assert secret not in raw


def test_interrupt_caught_as_exception_writes_no_error_type(
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _silence_beacons(monkeypatch)
    # The headless signal handler records the interrupt, then its SystemExit
    # reaches the runner's generic handler, which notes the class name.
    runner._note_exit_reason("interrupted")
    runner._note_exit_reason("error")
    runner._note_error_type("SystemExit")
    report_state.cleanup(status="interrupted")

    record = _written_record(report_state)
    assert record["exit_reason"] == "interrupted"
    assert "error_type" not in record


def test_resume_clears_prior_exit_reason(
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _silence_beacons(monkeypatch)
    runner._note_exit_reason("error")
    runner._note_error_type("RuntimeError")
    report_state.cleanup(status="failed")
    assert _written_record(report_state)["exit_reason"] == "error"

    resumed = ReportState(run_name="exit-reason-run")
    resumed.hydrate_from_run_dir()
    assert resumed.run_record["exit_reason"] == "error"
    resumed.set_scan_config({"targets": [], "scan_mode": "deep"})
    resumed.save_run_data()

    record = _written_record(resumed)
    assert record["status"] == "running"
    assert "exit_reason" not in record
    assert "error_type" not in record
    assert resumed.scan_ended_exit_reason is None
    assert resumed.scan_ended_error_type is None
