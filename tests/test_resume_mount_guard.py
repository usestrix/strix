"""A resumed run only remounts what a fresh run could have mounted."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import pytest

from strix.interface import cli_args
from strix.interface.cli_args import ResumeError, load_resume_state
from strix.interface.utils import check_mountable_dir


def _resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **record: Any) -> argparse.Namespace:
    monkeypatch.chdir(tmp_path)
    run_dir = tmp_path / "strix_runs" / "run_1"
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    args = argparse.Namespace(
        resume="run_1", instruction=None, skills=None, scan_mode=None, workspace_files=None
    )
    load_resume_state(args)
    return args


def _repository(path: Path) -> dict[str, Any]:
    return {
        "type": "repository",
        "details": {"cloned_repo_path": str(path), "workspace_subdir": "repo"},
        "original": "https://example.com/repo.git",
    }


def test_resume_rejects_a_repository_path_outside_the_clone_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setattr(cli_args, "repo_clone_root", lambda _run: tmp_path / "clones")

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(outside)])


def test_resume_remounts_a_clone_under_the_clone_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clone = tmp_path / "clones" / "repo"
    clone.mkdir(parents=True)
    monkeypatch.setattr(cli_args, "repo_clone_root", lambda _run: tmp_path / "clones")

    args = _resume(tmp_path, monkeypatch, targets_info=[_repository(clone)])

    assert [source["source_path"] for source in args.local_sources] == [str(clone)]


def test_resume_rejects_a_forbidden_workspace_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ResumeError, match="system"):
        _resume(tmp_path, monkeypatch, workspace_mount="/etc", user_instruction="x")


def test_check_mountable_dir_rejects_runtime_state() -> None:
    with pytest.raises(ValueError, match="system"):
        check_mountable_dir(Path("/run"))
