"""A report file that cannot be written must show up in run.json and at the end of the run."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING, Any

import pytest
from rich.console import Console

from strix.interface.main import _print_artifact_errors
from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import write_run_record


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="artifact-run")
    set_global_report_state(state)
    state.final_scan_result = "# Executive Summary\n\nNothing found."
    return state


def _run_record(state: ReportState) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((state.get_run_dir() / "run.json").read_text("utf-8"))
    return data


def _fail(*_args: Any, **_kwargs: Any) -> None:
    raise OSError(28, "No space left on device")


def test_failed_sarif_is_recorded_and_other_files_still_written(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.report.state.write_sarif", _fail)

    report_state.save_run_data()

    errors = _run_record(report_state)["artifact_errors"]
    assert list(errors) == ["findings.sarif"]
    assert "No space left on device" in errors["findings.sarif"]
    assert (report_state.get_run_dir() / "penetration_test_report.md").exists()
    assert report_state.artifact_errors == errors


def test_next_clean_save_clears_the_errors(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.report.state.write_sarif", _fail)
    report_state.save_run_data()
    monkeypatch.undo()
    monkeypatch.chdir(report_state.get_run_dir().parent.parent)

    report_state.save_run_data()

    assert "artifact_errors" not in _run_record(report_state)
    assert report_state.artifact_errors == {}


def test_html_failure_after_run_record_is_still_recorded(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.report.html_report.write_html_report", _fail)

    report_state.save_run_data()

    assert list(_run_record(report_state)["artifact_errors"]) == ["report.html"]


def test_unwritable_run_record_is_kept_in_memory(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.report.state.write_run_record", _fail)

    report_state.save_run_data()

    assert "run.json" in report_state.artifact_errors


def test_end_of_run_warning_lists_each_file() -> None:
    out = io.StringIO()
    errors = {"report.html": "OSError: disk full", "findings.sarif": "ValueError: [bad]"}

    _print_artifact_errors(Console(file=out, width=200), errors)

    text = out.getvalue()
    assert "2 output file(s) could not be written" in text
    assert "findings.sarif: ValueError: [bad]" in text
    assert "report.html: OSError: disk full" in text
    assert "artifact_errors" in text


def test_failed_executive_report_is_labelled_and_recorded(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.report.state.write_coverage", _fail)
    monkeypatch.setattr("strix.report.state.write_executive_report", _fail)

    report_state.save_run_data()

    errors = _run_record(report_state)["artifact_errors"]
    assert set(errors) == {"coverage.json", "penetration_test_report.md"}
    assert "run.json" not in report_state.artifact_errors


def test_html_failure_with_unwritable_rewrite_does_not_escape(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    report_state.save_run_data()
    writes = 0

    def write_once(run_dir: Path, record: dict[str, Any]) -> None:
        nonlocal writes
        writes += 1
        if writes > 1:
            raise OSError(28, "No space left on device")
        write_run_record(run_dir, record)

    monkeypatch.setattr("strix.report.html_report.write_html_report", _fail)
    monkeypatch.setattr("strix.report.state.write_run_record", write_once)

    report_state._write_artifacts()

    assert set(report_state.artifact_errors) == {"report.html", "run.json"}


def test_resumed_run_does_not_inherit_old_errors(tmp_path: Path) -> None:
    run_dir = tmp_path / "amberowl_runs" / "artifact-run"
    run_dir.mkdir(parents=True)
    old = {"run_name": "artifact-run", "artifact_errors": {"report.html": "OSError: old"}}
    (run_dir / "run.json").write_text(json.dumps(old), encoding="utf-8")
    state = ReportState(run_name="artifact-run")
    state._run_dir = run_dir

    state.hydrate_from_run_dir()

    assert "artifact_errors" not in state.run_record
