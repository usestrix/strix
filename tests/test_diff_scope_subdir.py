"""Diff-scope for a local target that is a subdirectory of a Git repository."""

from __future__ import annotations

import shutil
import subprocess
from typing import TYPE_CHECKING

import pytest

from strix.interface.utils import _resolve_repo_diff_scope, resolve_diff_scope_context


if TYPE_CHECKING:
    from pathlib import Path


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    git = shutil.which("git")
    assert git is not None, "git is required for diff-scope tests"
    return subprocess.run(  # noqa: S603
        [git, "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _make_feature_repo(tmp_path: Path) -> Path:
    """A repository with changes both inside and outside ``services/api``."""
    repo = tmp_path / "repo"
    api = repo / "services" / "api"
    other = repo / "other"
    api.mkdir(parents=True)
    other.mkdir(parents=True)
    (api / "app.py").write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")
    (api / "old.py").write_text("gone = 1\n", encoding="utf-8")
    (api / "mv.py").write_text("def hello():\n    return 'hello world'\n" * 3, encoding="utf-8")
    (api / "untouched.py").write_text("keep = 1\n", encoding="utf-8")
    (other / "service.py").write_text("y = 1\n", encoding="utf-8")
    (repo / "README.md").write_text("root\n", encoding="utf-8")

    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")

    _git(repo, "checkout", "-q", "-b", "feature")
    (api / "app.py").write_text("x = 2\ny = 2\nz = 3\n", encoding="utf-8")
    (api / "new.py").write_text("n = 1\n", encoding="utf-8")
    (api / "old.py").unlink()
    (api / "mv.py").rename(api / "moved.py")
    (other / "service.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "README.md").write_text("changed root\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "feature changes")
    return repo


def _make_subdir_only_repo(tmp_path: Path) -> Path:
    """A repository where only files outside the targeted subdirectory changed."""
    repo = tmp_path / "repo"
    api = repo / "services" / "api"
    other = repo / "other"
    api.mkdir(parents=True)
    other.mkdir(parents=True)
    (api / "app.py").write_text("x = 1\n", encoding="utf-8")
    (other / "service.py").write_text("y = 1\n", encoding="utf-8")

    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")

    _git(repo, "checkout", "-q", "-b", "feature")
    (other / "service.py").write_text("y = 2\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "outside change")
    return repo


def _source(repo: Path) -> dict[str, str]:
    return {"source_path": str(repo / "services" / "api"), "workspace_subdir": "api"}


def test_subdirectory_target_lists_only_files_below_it_relative_to_mount(tmp_path: Path) -> None:
    repo = _make_feature_repo(tmp_path)

    scope = _resolve_repo_diff_scope(_source(repo), "main", {})

    assert scope.added_files == ["new.py"]
    assert scope.modified_files == ["app.py"]
    assert scope.deleted_files == ["old.py"]
    assert scope.analyzable_files == ["app.py", "moved.py", "new.py"]
    assert scope.renamed_files == [{"old_path": "mv.py", "new_path": "moved.py", "similarity": 100}]


def test_repository_root_target_keeps_repository_relative_paths(tmp_path: Path) -> None:
    repo = _make_feature_repo(tmp_path)

    scope = _resolve_repo_diff_scope(
        {"source_path": str(repo), "workspace_subdir": "repo"},
        "main",
        {},
    )

    assert scope.added_files == ["services/api/new.py"]
    assert scope.modified_files == ["README.md", "other/service.py", "services/api/app.py"]
    assert scope.deleted_files == ["services/api/old.py"]
    assert "services/api/app.py" in scope.analyzable_files
    assert "other/service.py" in scope.analyzable_files
    assert {
        "old_path": "services/api/mv.py",
        "new_path": "services/api/moved.py",
        "similarity": 100,
    } in scope.renamed_files


def test_changes_outside_subdirectory_produce_no_analyzable_files(tmp_path: Path) -> None:
    repo = _make_subdir_only_repo(tmp_path)

    scope = _resolve_repo_diff_scope(_source(repo), "main", {})

    assert scope.analyzable_files == []
    assert scope.added_files == []
    assert scope.modified_files == []
    assert scope.deleted_files == []


def test_resolve_diff_scope_context_reports_mount_relative_paths(tmp_path: Path) -> None:
    repo = _make_feature_repo(tmp_path)

    result = resolve_diff_scope_context(
        local_sources=[_source(repo)],
        scope_mode="diff",
        diff_base="main",
        non_interactive=False,
        env={},
    )

    assert result.active is True
    (repo_metadata,) = result.metadata["repos"]
    assert repo_metadata["analyzable_files"] == ["app.py", "moved.py", "new.py"]
    assert repo_metadata["modified_files"] == ["app.py"]
    assert "other/service.py" not in result.instruction_block
    assert "README.md" not in result.instruction_block
    assert "- app.py" in result.instruction_block
    assert "- moved.py" in result.instruction_block


def test_resolve_diff_scope_context_for_outside_only_changes_is_empty(tmp_path: Path) -> None:
    repo = _make_subdir_only_repo(tmp_path)

    result = resolve_diff_scope_context(
        local_sources=[_source(repo)],
        scope_mode="diff",
        diff_base="main",
        non_interactive=False,
        env={},
    )

    assert result.active is True
    assert result.metadata["total_analyzable_files"] == 0
    assert "Primary Focus: No analyzable changed files detected." in result.instruction_block
    assert "other/service.py" not in result.instruction_block


@pytest.fixture(autouse=True)
def _skip_without_git() -> None:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
