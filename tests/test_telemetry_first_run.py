"""First-run telemetry is shared by both providers within a process."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from strix.telemetry import _common


@pytest.fixture
def marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(_common, "_FIRST_RUN_CACHED", None)
    return tmp_path / ".strix" / ".seen"


def test_first_run_is_cached_until_the_next_process(
    marker: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _common.is_first_run() is True
    assert marker.read_bytes() == b""
    assert _common.is_first_run() is True

    monkeypatch.setattr(_common, "_FIRST_RUN_CACHED", None)
    assert _common.is_first_run() is False


def test_another_process_creates_the_marker_first(
    marker: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    touch = Path.touch

    def competing_touch(path: Path, mode: int = 0o666, exist_ok: bool = True) -> None:
        # A concurrent process wins just before this process tries to create the marker.
        touch(marker, exist_ok=False)
        touch(path, mode=mode, exist_ok=exist_ok)

    monkeypatch.setattr(Path, "touch", competing_touch)
    assert _common.is_first_run() is False
    marker.unlink()
    assert _common.is_first_run() is False


def test_unwritable_marker_keeps_the_first_run_fallback(
    marker: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    denied = Mock(side_effect=PermissionError)
    monkeypatch.setattr(Path, "touch", denied)
    assert _common.is_first_run() is True
    assert not marker.exists()
    assert _common.is_first_run() is True
    denied.assert_called_once()
