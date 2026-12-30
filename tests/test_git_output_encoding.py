"""Git writes UTF-8; decoding it with the locale codec breaks non-ASCII names."""

from __future__ import annotations

import shutil
import subprocess
from typing import TYPE_CHECKING

import pytest

from strix.interface.cloud import source_upload
from strix.interface.utils import _run_git_command
from strix.report import state
from strix.tools.threat_model import tools as threat_model


if TYPE_CHECKING:
    from pathlib import Path


# U+00C1 is C3 81 in UTF-8, and cp1252 has no character at 0x81
_NAME = "\u00c1lvaro"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git = shutil.which("git")
    assert git is not None
    root = tmp_path / _NAME
    root.mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    for args in (
        ["init", "-q"],
        ["add", "app.py"],
        [*identity, "-c", "commit.gpgsign=false", "commit", "-qm", "init"],
        ["switch", "-qc", _NAME],
    ):
        subprocess.run([git, "-C", str(root), *args], check=True)  # noqa: S603
    return root


def test_source_selection_in_non_ascii_directory(repo: Path) -> None:
    manifest = source_upload.select_source(repo.resolve())

    assert [item.archive_name for item in manifest.files] == ["app.py"]


def test_threat_model_identity_of_non_ascii_checkout(repo: Path) -> None:
    assert threat_model._target_identity(str(repo)).endswith(_NAME)


def test_non_ascii_branch_name(repo: Path) -> None:
    assert state._git_head(str(repo))[1] == _NAME
    result = _run_git_command(repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    assert result.stdout.strip() == _NAME
