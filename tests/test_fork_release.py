"""scripts/fork-release.sh, run against a fake ``gh`` that logs its calls."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from strix.fork_version import FORK_VERSION


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="runs a bash script")

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "fork-release.sh"

FAKE_GH = """#!/usr/bin/env bash
echo "$*" >> "$GH_LOG"
case "$1 $2" in
  "release view") [[ -n "$GH_EXISTS" ]] && exit 0 || exit 1 ;;
  "release list") echo "$GH_PREVIOUS" ;;
esac
exit 0
"""


def _run(
    tmp_path: Path, *, exists: bool = False, previous: str = "", version: str | None = None
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    gh = bindir / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    log = tmp_path / "gh.log"
    log.write_text("")
    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "GH_LOG": str(log),
        "GH_EXISTS": "1" if exists else "",
        "GH_PREVIOUS": previous,
        "REPO": "owner/repo",
        "SHA": "abc123",
    }
    if version is not None:
        vfile = tmp_path / "fork_version.py"
        vfile.write_text(version)
        env["FORK_VERSION_FILE"] = str(vfile)
    result = subprocess.run(  # noqa: S603
        ["bash", str(SCRIPT)],  # noqa: S607
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, log.read_text().splitlines()


def _creates(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("release create")]


def test_first_release_uses_current_fork_version(tmp_path: Path) -> None:
    result, calls = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    (create,) = _creates(calls)
    expected = f"release create fork-v{FORK_VERSION} --repo owner/repo --target abc123"
    assert create.startswith(expected)
    assert "--generate-notes" not in create


def test_next_release_generates_notes_from_previous_tag(tmp_path: Path) -> None:
    result, calls = _run(tmp_path, previous="fork-v1.0.0")
    assert result.returncode == 0, result.stderr
    (create,) = _creates(calls)
    assert "--generate-notes --notes-start-tag fork-v1.0.0" in create


def test_previous_release_is_the_highest_version(tmp_path: Path) -> None:
    result, calls = _run(
        tmp_path, previous="fork-v1.17.9\nfork-v1.17.10", version='FORK_VERSION = "1.17.11"\n'
    )
    assert result.returncode == 0, result.stderr
    (create,) = _creates(calls)
    assert "--notes-start-tag fork-v1.17.10" in create


def test_existing_release_is_left_alone(tmp_path: Path) -> None:
    result, calls = _run(tmp_path, exists=True)
    assert result.returncode == 0, result.stderr
    assert _creates(calls) == []


def test_older_version_than_latest_release_fails(tmp_path: Path) -> None:
    result, calls = _run(tmp_path, previous="fork-v99.0.0")
    assert result.returncode == 1
    assert "older than the latest release" in result.stdout
    assert _creates(calls) == []


@pytest.mark.parametrize("text", ["", 'FORK_VERSION = "1.2"\n', 'VERSION = "1.2.3"\n'])
def test_missing_or_malformed_version_fails(tmp_path: Path, text: str) -> None:
    result, calls = _run(tmp_path, version=text)
    assert result.returncode == 1
    assert "no FORK_VERSION line" in result.stdout
    assert calls == []


def test_crlf_version_file_is_accepted(tmp_path: Path) -> None:
    result, calls = _run(tmp_path, version='FORK_VERSION = "2.3.4"\r\n')
    assert result.returncode == 0, result.stderr
    (create,) = _creates(calls)
    assert create.startswith("release create fork-v2.3.4 ")
