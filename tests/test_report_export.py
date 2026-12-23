"""Tests for the HTML report and the ``strix report`` export command."""

from __future__ import annotations

import json
from io import BytesIO
from typing import TYPE_CHECKING

from pypdf import PdfReader

from strix.interface.report_cli import run_report
from strix.report.html_report import render_html_report
from strix.report.state import ReportState


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


_XSS = '<script>alert("x")</script>'


def _make_run(base: Path, name: str = "run-1") -> Path:
    run_dir = base / "amberowl_runs" / name
    run_dir.mkdir(parents=True)
    record = {"run_name": name, "status": "completed", "start_time": "2026-12-11T10:00:00Z"}
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    vulns = [
        {
            "id": "vuln-0001",
            "title": f"Stored XSS {_XSS}",
            "severity": "high",
            "timestamp": "2026-12-11 10:00:00 UTC",
            "cwe": "CWE-79",
            "description": f"Comment body is rendered raw: {_XSS}",
            "poc_script_code": f"curl -d 'c={_XSS}' https://app.example.test/c",
            "remediation_steps": "[click](javascript:alert(1)) encode output",
        },
        {"id": "vuln-0002", "title": "Banner", "severity": "info", "timestamp": "x"},
    ]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")
    (run_dir / "penetration_test_report.md").write_text(
        "# Security Penetration Test Report\n\n## Executive Summary\n\nTwo findings.\n",
        encoding="utf-8",
    )
    return run_dir


def test_html_report_contains_findings_and_no_live_markup(tmp_path: Path) -> None:
    html = render_html_report(_make_run(tmp_path))

    assert html.startswith("<!DOCTYPE html>")
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "<h2>Executive Summary</h2>" in html
    assert 'id="vuln-0001"' in html
    assert "OWASP Top 10 (2021):" in html
    assert "<b>1</b>High" in html
    assert "<b>1</b>Info" in html
    # Target-controlled text is escaped everywhere, and javascript: links are dropped.
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert 'href="javascript:' not in html


def test_html_report_without_findings(tmp_path: Path) -> None:
    run_dir = tmp_path / "empty"
    run_dir.mkdir()
    (run_dir / "run.json").write_text("{}", encoding="utf-8")
    assert "No findings were recorded for this run." in render_html_report(run_dir)


def test_report_state_writes_report_html(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="html-run")
    state.final_scan_result = "## Executive Summary\n\nNothing critical."
    state.save_run_data(mark_complete=True)
    html = (state.get_run_dir() / "report.html").read_text(encoding="utf-8")
    assert "Nothing critical." in html


def test_cli_html_uses_latest_run_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    run_dir = _make_run(tmp_path)
    assert run_report([]) == 0
    assert (run_dir / "report.html").is_file()
    assert "HTML report:" in capsys.readouterr().out


def test_cli_pdf_is_encrypted_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    _make_run(tmp_path)
    output = tmp_path / "out.pdf"
    assert run_report(["run-1", "--format", "pdf", "-o", str(output)]) == 0

    printed = capsys.readouterr().out
    password = next(
        line.split(": ", 1)[1] for line in printed.splitlines() if line.startswith("Password: ")
    )
    reader = PdfReader(BytesIO(output.read_bytes()))
    assert reader.is_encrypted
    assert reader.decrypt(password)
    assert "Stored XSS" in "".join(page.extract_text() or "" for page in reader.pages)


def test_cli_pdf_unencrypted_and_by_path(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    assert run_report([str(run_dir), "--format", "pdf", "--no-encrypt"]) == 0
    reader = PdfReader(BytesIO((run_dir / "report-run-1.pdf").read_bytes()))
    assert not reader.is_encrypted


def test_cli_unknown_run_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert run_report(["nope"]) == 1
    assert run_report([]) == 1


def test_corrupt_findings_file_fails_instead_of_empty_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _make_run(tmp_path)
    (run_dir / "vulnerabilities.json").write_text("[{broken", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert run_report([str(run_dir), "--format", "html", "-o", str(tmp_path / "r.html")]) == 1
    assert "not valid JSON" in " ".join(capsys.readouterr().err.split())
    assert not (tmp_path / "r.html").exists()


def test_unwritable_output_is_an_error_not_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _make_run(tmp_path)
    target = tmp_path / "missing-dir" / "r.html"

    assert run_report([str(run_dir), "--format", "html", "-o", str(target)]) == 1
    assert "Could not write the report" in capsys.readouterr().err
