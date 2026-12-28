"""Regression tests: a repository target whose name is a dot-dot segment must
not escape its per-run clone directory and delete other runs' clones."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.interface import utils
from strix.interface.utils import clone_repository, derive_repo_base_name, sanitize_name


if TYPE_CHECKING:
    from pathlib import Path


def test_sanitize_name_rejects_dot_only_segments() -> None:
    assert sanitize_name("..") == "target"
    assert sanitize_name(".") == "target"
    assert sanitize_name("...") == "target"
    # A legitimate dotted name is still preserved.
    assert sanitize_name("repo.name") == "repo.name"


def test_derive_repo_base_name_neutralises_dotdot_last_segment() -> None:
    assert derive_repo_base_name("git@host:..") == "target"
    assert derive_repo_base_name("https://host/x/..") == "target"
    assert derive_repo_base_name("https://host/org/repo.git") == "repo"


def test_clone_repository_refuses_to_escape_run_clone_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(utils.tempfile, "gettempdir", lambda: str(tmp_path))

    # A sibling run's clone that must survive a hostile target string.
    victim = tmp_path / "strix_repos" / "other-run" / "repo"
    victim.mkdir(parents=True)
    (victim / "keep.txt").write_text("precious", encoding="utf-8")

    with pytest.raises(ValueError, match="escapes the run clone directory"):
        clone_repository("git@host:..", "this-run", dest_name="..")

    # rmtree must never have run against the shared strix_repos parent.
    assert (victim / "keep.txt").read_text(encoding="utf-8") == "precious"
