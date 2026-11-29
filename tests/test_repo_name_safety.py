from __future__ import annotations

import shutil
import subprocess
import tempfile
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.utils import clone_repository, derive_repo_base_name, sanitize_name


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (".", "target"),
        ("..", "target"),
        ("...", "target"),
        ("repo.name", "repo.name"),
        (".github", ".github"),
        ("a..b", "a..b"),
        ("my repo", "my-repo"),
        ("", "target"),
    ],
)
def test_sanitize_name(name: str, expected: str) -> None:
    assert sanitize_name(name) == expected


@pytest.mark.parametrize(
    "repo_url", ["git@host:..", "https://host/org/..", "https://host/org/..git", "git@host:..git"]
)
def test_derive_repo_base_name_rejects_dot_segments(repo_url: str) -> None:
    assert derive_repo_base_name(repo_url) == "target"


@pytest.mark.parametrize("dest_name", ["..", ".", "nested/../.."])
def test_clone_repository_rejects_unsafe_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dest_name: str
) -> None:
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda _command: "/usr/bin/git")
    keep = tmp_path / "strix_repos" / "other-run" / "keep.txt"
    keep.parent.mkdir(parents=True)
    keep.write_text("keep", encoding="utf-8")

    def fail_run(*_args: Any, **_kwargs: Any) -> None:
        pytest.fail("Git must not run for an unsafe destination")

    monkeypatch.setattr(subprocess, "run", fail_run)

    with pytest.raises(ValueError) as exc_info:
        clone_repository("https://host/org/repo.git", "current-run", dest_name=dest_name)

    assert str(exc_info.value) == (
        f"Refusing to clone into {dest_name!r}: it resolves outside the run directory"
    )
    assert keep.read_text(encoding="utf-8") == "keep"


def test_clone_repository_accepts_valid_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda _command: "/usr/bin/git")
    calls: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    repo_url = "https://host/org/repo.git"
    expected_path = tmp_path / "strix_repos" / "current-run" / "repo"

    result = clone_repository(repo_url, "current-run", dest_name="repo")

    assert result == str(expected_path.absolute())
    assert calls == [["/usr/bin/git", "clone", repo_url, str(expected_path)]]


@pytest.mark.parametrize(
    ("repo_url", "expected_name"),
    [
        ("https://host/org/..", "target"),
        ("https://host/org/.", "target"),
        ("https://host/org/repo.git", "repo"),
    ],
)
def test_clone_repository_derives_a_safe_default_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo_url: str, expected_name: str
) -> None:
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda _command: "/usr/bin/git")
    calls: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    expected_path = tmp_path / "strix_repos" / "current-run" / expected_name

    result = clone_repository(repo_url, "current-run")

    assert result == str(expected_path.absolute())
    assert calls == [["/usr/bin/git", "clone", repo_url, str(expected_path)]]
