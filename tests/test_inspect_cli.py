"""Tests for the read-only ``strix targets`` and ``strix runs`` commands."""

from __future__ import annotations

import importlib
import json
import os
import sys
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.completions import completion_candidates
from strix.interface.inspect_cli import run_runs, run_targets


if TYPE_CHECKING:
    from pathlib import Path

cli_main: Any = importlib.import_module("strix.interface.main")


def _json_out(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    captured = capsys.readouterr()
    return json.loads(captured.out)


def _write_openapi(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "openapi": "3.0.1",
                "info": {"title": "Demo API", "version": "1"},
                "servers": [{"url": "https://api.demo.test/v1"}],
                "paths": {"/ping": {"get": {"summary": "Ping"}}},
            }
        ),
        encoding="utf-8",
    )
    return path


# --- strix targets ---------------------------------------------------------


def test_targets_json_resolves_web_and_local_targets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "my project"
    project.mkdir()
    (project / "app.py").write_text("print('hi')\n", encoding="utf-8")

    code = run_targets(["-t", "https://example.com/search?q=1", "-t", str(project), "--json"])

    assert code == 0
    payload = _json_out(capsys)
    assert payload["count"] == 2
    web, local = payload["targets"]
    assert web == {
        "type": "web_application",
        "original": "https://example.com/search?q=1",
        "value": "https://example.com/search?q=1",
    }
    assert local["type"] == "local_code"
    assert local["original"] == str(project)
    assert local["value"] == str(project.resolve())
    assert local["workspace_subdir"] == "my-project"


def test_targets_reports_localhost_rewrite(capsys: pytest.CaptureFixture[str]) -> None:
    code = run_targets(["-t", "http://localhost:3000", "--json"])

    assert code == 0
    (target,) = _json_out(capsys)["targets"]
    assert target["type"] == "web_application"
    assert target["original"] == "http://localhost:3000"
    assert target["value"] == "http://host.docker.internal:3000"


def test_targets_reads_target_list_with_bom(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target_list = tmp_path / "targets.txt"
    target_list.write_bytes(
        b"\xef\xbb\xbf# comment\nhttps://one.example.test\n\nhttps://two.example.test\n"
    )

    code = run_targets(["--target-list", str(target_list), "--json"])

    assert code == 0
    payload = _json_out(capsys)
    assert payload["count"] == 2
    assert [row["original"] for row in payload["targets"]] == [
        "https://one.example.test",
        "https://two.example.test",
    ]
    assert {row["type"] for row in payload["targets"]} == {"web_application"}


def test_targets_includes_api_spec_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = _write_openapi(tmp_path / "openapi.json")

    code = run_targets(["-t", str(spec), "--json"])

    assert code == 0
    (target,) = _json_out(capsys)["targets"]
    assert target["type"] == "api_spec"
    assert target["value"] == str(spec.resolve())
    assert target["spec_format"] == "openapi"
    assert target["spec_title"] == "Demo API"
    assert target["base_urls"] == ["https://api.demo.test/v1"]


def test_targets_human_output_shows_type_and_spec_details(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = _write_openapi(tmp_path / "openapi.json")

    code = run_targets(["-t", str(spec)])

    assert code == 0
    out = capsys.readouterr().out
    assert "Resolved 1 target(s):" in out
    assert "[api_spec]" in out
    assert "spec: Demo API (openapi)" in out
    assert "base URLs: https://api.demo.test/v1" in out


def test_targets_rejects_invalid_target_with_exit_code_two(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run_targets(["-t", "not-a-target"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "Invalid target 'not-a-target'" in captured.err


def test_targets_requires_at_least_one_target() -> None:
    with pytest.raises(SystemExit) as excinfo:
        run_targets([])

    assert excinfo.value.code == 2


def test_targets_sanitizes_terminal_controls_in_human_output(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run_targets(["-t", "https://example.com/\x1b[31mred"])

    assert code == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\\x1b" in out


# --- strix runs ------------------------------------------------------------


def _write_run(
    base: Path,
    name: str,
    record: object,
    *,
    modified: float,
    findings: int | None = None,
    resumable: bool = True,
) -> None:
    run_dir = base / name
    run_dir.mkdir(parents=True)
    record_path = run_dir / "run.json"
    record_path.write_text(
        record if isinstance(record, str) else json.dumps(record), encoding="utf-8"
    )
    if resumable:
        (run_dir / ".state").mkdir()
        (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    if findings is not None:
        (run_dir / "vulnerabilities.json").write_text(
            json.dumps([{"id": f"vuln-{i}"} for i in range(findings)]),
            encoding="utf-8",
        )
    os.utime(record_path, (modified, modified))


@pytest.fixture
def runs_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    base = tmp_path / "strix_runs"
    _write_run(
        base,
        "alpha_1111",
        {
            "status": "completed",
            "start_time": "2026-10-04T10:00:00+00:00",
            "end_time": "2026-10-04T10:05:00+00:00",
            "targets_info": [{"type": "web_application", "original": "https://alpha.test"}],
            "llm_usage": {"cost": 1.25, "input_tokens": 100},
        },
        modified=1_000,
        findings=2,
        resumable=True,
    )
    _write_run(
        base,
        "beta_2222",
        {
            "status": "failed",
            "start_time": "2026-10-04T11:00:00+00:00",
            "targets_info": [{"type": "web_application", "original": "https://beta.test"}],
            "llm_usage": {"cost": 0.0},
        },
        modified=3_000,
        findings=0,
        resumable=False,
    )
    return tmp_path


@pytest.mark.usefixtures("runs_workspace")
def test_runs_json_lists_newest_first_with_findings_and_cost(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run_runs(["--json"])

    assert code == 0
    payload = _json_out(capsys)
    assert payload["count"] == 2
    assert payload["total"] == 2
    newest, oldest = payload["runs"]
    assert newest["run_name"] == "beta_2222"
    assert newest["status"] == "failed"
    assert newest["target"] == "https://beta.test"
    assert newest["findings"] == 0
    assert newest["cost_usd"] == 0.0
    assert newest["resumable"] is False
    assert oldest["run_name"] == "alpha_1111"
    assert oldest["status"] == "completed"
    assert oldest["findings"] == 2
    assert oldest["cost_usd"] == 1.25
    assert oldest["resumable"] is True
    assert oldest["started_at"] == "2026-10-04T10:00:00+00:00"
    assert oldest["ended_at"] == "2026-10-04T10:05:00+00:00"


@pytest.mark.usefixtures("runs_workspace")
def test_runs_limit_and_all_flags(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_runs(["--json", "--limit", "1"]) == 0
    payload = _json_out(capsys)
    assert payload["count"] == 1
    assert payload["total"] == 2
    assert [run["run_name"] for run in payload["runs"]] == ["beta_2222"]

    assert run_runs(["--json", "--limit", "1", "--all"]) == 0
    payload = _json_out(capsys)
    assert payload["count"] == 2
    assert [run["run_name"] for run in payload["runs"]] == ["beta_2222", "alpha_1111"]


@pytest.mark.usefixtures("runs_workspace")
def test_runs_human_output_has_columns_and_truncation_hint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run_runs(["--limit", "1"])

    assert code == 0
    out = capsys.readouterr().out
    assert "RUN" in out
    assert "FINDINGS" in out
    assert "beta_2222" in out
    assert "https://beta.test" in out
    assert "alpha_1111" not in out
    assert "Showing 1 of 2 runs" in out


def test_runs_empty_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    assert run_runs([]) == 0
    out = capsys.readouterr().out
    assert "No runs found under ./strix_runs." in out

    assert run_runs(["--json"]) == 0
    payload = _json_out(capsys)
    assert payload == {"count": 0, "total": 0, "runs": []}


def test_runs_ignores_non_finite_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    _write_run(
        tmp_path / "strix_runs",
        "nan_0001",
        {"status": "completed", "llm_usage": {"cost": float("nan")}},
        modified=1_000,
    )

    assert run_runs(["--json"]) == 0
    (run,) = _json_out(capsys)["runs"]
    assert run["cost_usd"] == 0.0


def test_runs_rejects_non_positive_limit() -> None:
    with pytest.raises(SystemExit) as excinfo:
        run_runs(["--limit", "0"])

    assert excinfo.value.code == 2


# --- dispatch and shell completion ----------------------------------------


def test_main_dispatches_runs_before_scan_setup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["strix", "runs", "--json"])

    with pytest.raises(SystemExit) as excinfo:
        cli_main.main()

    assert excinfo.value.code == 0
    assert _json_out(capsys) == {"count": 0, "total": 0, "runs": []}


def test_main_dispatches_targets_before_scan_setup(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "targets", "-t", "https://example.com/", "--json"])

    with pytest.raises(SystemExit) as excinfo:
        cli_main.main()

    assert excinfo.value.code == 0
    payload = _json_out(capsys)
    assert payload["targets"][0]["type"] == "web_application"


def test_completions_offer_new_commands_and_flags() -> None:
    assert completion_candidates(["tar"]) == ["targets"]
    assert completion_candidates(["ru"]) == ["runs"]
    assert "--target" in completion_candidates(["targets", "--"])
    assert "--target-list" in completion_candidates(["targets", "--"])
    assert "--json" in completion_candidates(["targets", "--"])
    assert completion_candidates(["targets", "--target-list", ""]) == []
    assert {"--limit", "--all", "--json"} <= set(completion_candidates(["runs", "--"]))
    assert completion_candidates(["runs", "--limit", ""]) == []
