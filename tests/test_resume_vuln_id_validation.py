"""Scan resume must not trust a finding id from vulnerabilities.json as a path."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from strix.report.state import ReportState


if TYPE_CHECKING:
    from pathlib import Path


def _write_vulns(run_dir: Path, entries: list[dict[str, object]]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "vulnerabilities.json").write_text(json.dumps(entries), encoding="utf-8")


def test_hydrate_rejects_a_traversing_finding_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="run-1")
    _write_vulns(
        state.get_run_dir(),
        [
            {
                "id": "../../../README",
                "title": "planted",
                "severity": "high",
                "timestamp": "2026-07-02 10:00:00 UTC",
            }
        ],
    )

    with pytest.raises(RuntimeError, match="not a vuln-NNNN id"):
        state.hydrate_from_run_dir()


def test_hydrate_accepts_a_well_formed_finding_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="run-1")
    _write_vulns(
        state.get_run_dir(),
        [
            {
                "id": "vuln-0001",
                "title": "SQL Injection",
                "severity": "high",
                "timestamp": "2026-07-02 10:00:00 UTC",
            }
        ],
    )

    state.hydrate_from_run_dir()

    assert "vuln-0001" in state._saved_vuln_ids
    assert len(state.vulnerability_reports) == 1
