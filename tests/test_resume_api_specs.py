"""``--resume`` places a run's staged API specs back in front of the sandbox."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from strix.interface import cli_args
from strix.interface.scan_setup import prepare_run


OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "Shop API", "version": "1"},
    "servers": [{"url": "https://api.shop.test/v1"}],
    "paths": {"/users": {"get": {"summary": "list users"}}},
}


def _write_spec(path: Path, title: str = "Shop API") -> Path:
    spec = dict(OPENAPI, info={"title": title, "version": "1"})
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def _staging_dir(run_name: str) -> Path:
    return Path(tempfile.gettempdir()) / "strix_api_specs" / run_name


def _start_fresh_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spec: Path, staged: list[Path]
) -> tuple[Any, Path]:
    """Drive the real startup path for a spec target, up to its first snapshot."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", str(spec)])
    args = cli_args.parse_arguments()
    prepare_run(args)
    run_dir = tmp_path / "strix_runs" / args.run_name
    (run_dir / ".state").mkdir(parents=True, exist_ok=True)
    (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    staged.append(_staging_dir(args.run_name))
    return args, run_dir


@pytest.fixture
def staged() -> Any:
    """The per-run staging directories a test created, removed afterwards."""
    created: list[Path] = []
    yield created
    for path in created:
        shutil.rmtree(path, ignore_errors=True)


def test_resume_restores_the_staged_api_spec_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, staged: list[Path]
) -> None:
    """A resumed run hands the sandbox the same spec source the run started with."""
    original, _ = _start_fresh_run(
        tmp_path, monkeypatch, _write_spec(tmp_path / "openapi.json"), staged
    )
    assert [source["workspace_subdir"] for source in original.local_sources] == ["api-specs"]

    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--resume", original.run_name])
    resumed = cli_args.parse_arguments()

    assert resumed.local_sources == original.local_sources
    assert Path(resumed.local_sources[0]["source_path"]).is_dir()


def test_resume_serves_the_staged_copy_after_the_original_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, staged: list[Path]
) -> None:
    """The staged copy wins over a later edit of the file the run was pointed at."""
    spec = _write_spec(tmp_path / "openapi.json")
    original, _ = _start_fresh_run(tmp_path, monkeypatch, spec, staged)
    staged_spec = Path(original.local_sources[0]["source_path"]) / "openapi.json"
    staged_text = staged_spec.read_text(encoding="utf-8")

    _write_spec(spec, title="Edited After The Run")

    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--resume", original.run_name])
    resumed = cli_args.parse_arguments()

    restored = Path(resumed.local_sources[0]["source_path"]) / "openapi.json"
    assert restored == staged_spec
    assert restored.read_text(encoding="utf-8") == staged_text


def test_resume_fails_before_launch_when_the_staged_spec_is_gone(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    staged: list[Path],
) -> None:
    """A vanished staged spec is an actionable resume error, not a silent gap."""
    original, _ = _start_fresh_run(
        tmp_path, monkeypatch, _write_spec(tmp_path / "openapi.json"), staged
    )
    staging = _staging_dir(original.run_name)
    shutil.rmtree(staging)

    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--resume", original.run_name])
    with pytest.raises(SystemExit):
        cli_args.parse_arguments()

    stderr = capsys.readouterr().err
    assert "staged API spec" in stderr
    assert str(staging / "openapi.json") in stderr
