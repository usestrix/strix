"""One process per scan."""

from __future__ import annotations

import subprocess
import sys
from typing import TYPE_CHECKING

import pytest

from strix.core.run_lock import RunInUseError, lock_run, release_runs


if TYPE_CHECKING:
    from pathlib import Path

_OTHER = """
import sys
from pathlib import Path
from strix.core.run_lock import lock_run
lock_run(Path(sys.argv[1]))
print("locked", flush=True)
sys.stdin.read()
"""


def _other(run_dir: Path) -> subprocess.Popen[bytes]:
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", _OTHER, str(run_dir)], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == b"locked"
    return process


def test_a_scan_runs_in_one_process_and_is_free_after_a_crash(tmp_path: Path) -> None:
    run_dir = tmp_path / "amberowl_runs" / "shop"
    with _other(run_dir) as other:
        with pytest.raises(RunInUseError, match="shop is running in another amberowl"):
            lock_run(run_dir)
        lock_run(run_dir.with_name("another"))
        other.kill()
    lock_run(run_dir)
    lock_run(run_dir)


def test_a_released_scan_can_go_on_in_another_process(tmp_path: Path) -> None:
    lock_run(tmp_path)
    release_runs()
    with _other(tmp_path) as other:
        other.kill()


@pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")
def test_the_lock_does_not_follow_a_link(tmp_path: Path) -> None:
    (tmp_path / "run" / ".state").mkdir(parents=True)
    (tmp_path / "run" / ".state" / "in-use.lock").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError, match=r".+"):
        lock_run(tmp_path / "run")
    assert not (tmp_path / "elsewhere").exists()
