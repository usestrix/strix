"""Scans live in amberowl_runs; those from the old strix_runs folder stay usable."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import TYPE_CHECKING

import pytest

from strix.core.paths import (
    create_run_dir,
    latest_run_dir,
    run_dir_for,
    run_record_path,
    shown_run_dir,
    stored_run_dirs,
)
from strix.interface.viewer.server import build_runs_payload, resolve_run_dir
from strix.report.runs import list_run_summaries


if TYPE_CHECKING:
    from pathlib import Path


def _run(base: Path, folder: str, name: str, *, age: int = 0) -> Path:
    run_dir = base / folder / name
    run_dir.mkdir(parents=True)
    record = run_dir / "run.json"
    record.write_text(json.dumps({"run_name": name, "status": "completed"}), encoding="utf-8")
    os.utime(record, (1_700_000_000 - age, 1_700_000_000 - age))
    return run_dir


@pytest.fixture(autouse=True)
def _in_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def test_a_new_run_goes_into_the_new_folder(tmp_path: Path) -> None:
    (tmp_path / "strix_runs").mkdir()
    assert run_dir_for("fresh") == tmp_path / "amberowl_runs" / "fresh"


def test_an_old_run_is_continued_where_it_is(tmp_path: Path) -> None:
    old = _run(tmp_path, "strix_runs", "old")
    assert run_dir_for("old") == old
    assert not (tmp_path / "amberowl_runs").exists()


def test_a_folder_without_a_record_is_no_old_run(tmp_path: Path) -> None:
    (tmp_path / "strix_runs" / "junk").mkdir(parents=True)
    assert run_dir_for("junk") == tmp_path / "amberowl_runs" / "junk"


def test_lists_show_both_folders_and_prefer_the_new_one(tmp_path: Path) -> None:
    _run(tmp_path, "strix_runs", "old", age=10)
    _run(tmp_path, "strix_runs", "twice", age=20)
    new = _run(tmp_path, "amberowl_runs", "twice", age=5)
    assert [run.run_name for run in list_run_summaries()] == ["twice", "old"]
    assert latest_run_dir() == new
    assert new in stored_run_dirs(tmp_path / "strix_runs")


def test_only_an_old_folder_is_enough(tmp_path: Path) -> None:
    old = _run(tmp_path, "strix_runs", "old")
    assert latest_run_dir() == old


def test_the_viewer_reaches_both_folders_and_nothing_else(tmp_path: Path) -> None:
    old = _run(tmp_path, "strix_runs", "old")
    new = _run(tmp_path, "amberowl_runs", "new")
    _run(tmp_path, "elsewhere", "other")
    base = new.parent
    assert build_runs_payload(base, verified=True)["count"] == 2
    assert resolve_run_dir(base, "old", new) == old.resolve()
    for outside in ("../elsewhere/other", "..", "other"):
        assert resolve_run_dir(base, outside, new) is None


def test_other_folders_are_not_mixed(tmp_path: Path) -> None:
    mine = _run(tmp_path, "elsewhere", "mine")
    _run(tmp_path, "amberowl_runs", "new")
    assert stored_run_dirs(mine.parent) == [mine]


def test_git_never_sees_the_scans(tmp_path: Path) -> None:
    git = shutil.which("git")
    assert git is not None
    subprocess.run([git, "init", "-q"], check=True, cwd=tmp_path)  # noqa: S603
    (tmp_path / ".gitignore").write_text("strix_runs/\n", encoding="utf-8")
    create_run_dir(run_dir_for("one"))
    (run_dir_for("one") / "vulnerabilities.json").write_text("[]", encoding="utf-8")
    status = [git, "status", "--porcelain", "--untracked-files=all"]
    shown = subprocess.check_output(status, cwd=tmp_path, text=True)  # noqa: S603
    assert shown.split() == ["??", ".gitignore"]


def test_an_own_ignore_file_is_kept(tmp_path: Path) -> None:
    ignore = tmp_path / "amberowl_runs" / ".gitignore"
    ignore.parent.mkdir()
    ignore.write_text("mine\n", encoding="utf-8")
    create_run_dir(run_dir_for("one"))
    assert ignore.read_text(encoding="utf-8") == "mine\n"


def test_no_ignore_file_lands_next_to_a_folder_of_ones_own(tmp_path: Path) -> None:
    create_run_dir(tmp_path / "mine" / "one")
    assert not (tmp_path / "mine" / ".gitignore").exists()


def test_the_shown_path_is_where_the_run_really_is(tmp_path: Path) -> None:
    _run(tmp_path, "strix_runs", "old")
    assert shown_run_dir("old") == "strix_runs/old"
    assert shown_run_dir("new") == "amberowl_runs/new"


def test_a_run_that_cannot_be_read_does_not_break_the_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = _run(tmp_path, "amberowl_runs", "good")
    _run(tmp_path, "amberowl_runs", "locked")

    def record(run_dir: Path) -> Path:
        if run_dir.name == "locked":
            raise PermissionError
        return run_record_path(run_dir)

    monkeypatch.setattr("strix.core.paths.run_record_path", record)
    assert stored_run_dirs(good.parent) == [good]
