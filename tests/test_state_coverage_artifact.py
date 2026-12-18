"""coverage.json is a deliverable artifact, not runtime state."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from strix import i18n
from strix.core.paths import runtime_state_dir
from strix.report.state import ReportState
from strix.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    report_state = ReportState(run_name="run-1")
    hydrate_coverage_from_disk(runtime_state_dir(report_state.get_run_dir()))
    return report_state


def _record_a_cleared_surface() -> None:
    _record_impl(
        surface="POST /api/orders/{id}",
        risk_area="SQL injection",
        outcome="no_issue_found",
        evidence="14 parameters fuzzed; every query parameterized.",
        agent_id="agent-1",
        agent_name="injection-tester",
    )


def test_coverage_is_written_beside_the_other_artifacts(state: ReportState) -> None:
    _record_a_cleared_surface()

    state._save_artifacts()

    document = json.loads((state.get_run_dir() / "coverage.json").read_text(encoding="utf-8"))
    assert document["entries"][0]["risk_area"] == "SQL injection"
    assert document["summary"]["surfaces_reviewed"] == 1


def test_cleared_surfaces_reach_sarif(state: ReportState) -> None:
    _record_a_cleared_surface()

    state._save_artifacts()

    sarif = json.loads((state.get_run_dir() / "findings.sarif").read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert [result["kind"] for result in results] == ["pass"]


def test_artifacts_still_land_when_coverage_is_empty(state: ReportState) -> None:
    state.final_scan_result = "Scan complete."

    state._save_artifacts()

    run_dir = state.get_run_dir()
    assert (run_dir / "penetration_test_report.md").is_file()
    document = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    assert document["entries"] == []


def test_locale_lookup_error_does_not_interrupt_artifacts(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = state.get_run_dir()
    run_dir.mkdir(parents=True, exist_ok=True)
    report_path = run_dir / "penetration_test_report.md"
    report_path.write_text("# Previous report\n", encoding="utf-8")
    state.final_scan_result = "Updated summary."
    expected_findings = [
        {
            "id": "vuln-0001",
            "title": "Example finding",
            "severity": "low",
            "timestamp": "2026-07-02 10:00:00 UTC",
        }
    ]
    state.vulnerability_reports = expected_findings.copy()

    monkeypatch.setattr(i18n, "_locales", {})
    monkeypatch.setattr(i18n, "_language", "es")
    locale_path = i18n._locales_dir / "es.json"
    exists = Path.exists

    def exists_with_failed_locale(path: Path) -> bool:
        if path == locale_path:
            raise OSError("locale existence check failed")
        return exists(path)

    monkeypatch.setattr(Path, "exists", exists_with_failed_locale)

    state.save_run_data(mark_complete=True)

    report = report_path.read_text(encoding="utf-8")
    assert report.startswith("# Security Penetration Test Report\n\n**Generated:** ")
    assert report.endswith("\n\nUpdated summary.\n")
    assert (run_dir / "vulnerabilities" / "vuln-0001.md").is_file()
    with (run_dir / "vulnerabilities.csv").open(encoding="utf-8", newline="") as index_file:
        assert [row["id"] for row in csv.DictReader(index_file)] == ["vuln-0001"]
    index = json.loads((run_dir / "vulnerabilities.json").read_text(encoding="utf-8"))
    assert index == expected_findings
    sarif = json.loads((run_dir / "findings.sarif").read_text(encoding="utf-8"))
    assert "Example finding" in sarif["runs"][0]["results"][0]["message"]["text"]
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert run["status"] == "completed"
