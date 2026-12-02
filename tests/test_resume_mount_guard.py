"""A resumed run only remounts what a fresh run could have mounted."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

import pytest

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

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(outside)])


def test_resume_rejects_a_symlink_out_of_the_clone_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    clone_root = tmp_path / "strix_repos" / "run_1"
    clone_root.mkdir(parents=True)
    (clone_root / "repo").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(clone_root / "repo")])


def test_resume_rejects_another_runs_clone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clone = tmp_path / "strix_repos" / "run_2" / "repo"
    clone.mkdir(parents=True)

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(clone)])


def test_resume_remounts_a_clone_after_the_temp_dir_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clone = tmp_path / "old_tmp" / "strix_repos" / "run_1" / "repo"
    clone.mkdir(parents=True)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "new_tmp"))

    args = _resume(tmp_path, monkeypatch, targets_info=[_repository(clone)])

    assert [source["source_path"] for source in args.local_sources] == [str(clone)]


def test_resume_remounts_a_clone_in_a_symlinked_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    temp = tmp_path / "tmp"
    clone = tmp_path / "cache" / "run_1" / "repo"
    clone.mkdir(parents=True)
    temp.mkdir()
    (temp / "strix_repos").symlink_to(tmp_path / "cache", target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(temp))

    args = _resume(
        tmp_path, monkeypatch, targets_info=[_repository(temp / "strix_repos" / "run_1" / "repo")]
    )

    assert args.targets_info[0]["details"]["cloned_repo_path"] == str(
        temp / "strix_repos" / "run_1" / "repo"
    )


def test_resume_rejects_a_workspace_mount_other_than_the_run_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, workspace_mount=str(outside), user_instruction="x")


def test_resume_remounts_the_directory_the_run_was_started_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    args = _resume(tmp_path, monkeypatch, workspace_mount=str(tmp_path), user_instruction="x")

    assert [source["source_path"] for source in args.local_sources] == [str(tmp_path)]


def test_check_mountable_dir_rejects_runtime_state() -> None:
    runtime_dir = Path("/run")
    if not runtime_dir.is_dir():
        pytest.skip("no /run on this platform")
    with pytest.raises(ValueError, match="system"):
        check_mountable_dir(runtime_dir)
