"""One process per scan: two that continue the same one would mix up its files."""

from __future__ import annotations

import logging
import os
import sys
from typing import IO, TYPE_CHECKING

from strix.core.paths import runtime_state_dir


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

_LOCK_FILENAME = "in-use.lock"
# Open as long as this process runs the scan. The system frees a lock when its process
# ends, however that happens, so no scan stays locked after a crash.
_held: dict[Path, IO[bytes]] = {}


class RunInUseError(ValueError):
    """Another amberowl runs this scan."""


if sys.platform == "win32":
    import msvcrt

    def _lock(file: IO[bytes]) -> None:
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except PermissionError as error:
            raise BlockingIOError from error
else:
    import fcntl

    def _lock(file: IO[bytes]) -> None:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)


def lock_run(run_dir: Path) -> None:
    """Keep every other process from running this scan until :func:`release_runs`."""
    path = runtime_state_dir(run_dir.resolve()) / _LOCK_FILENAME
    if path in _held:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    # Not through a link that points somewhere else.
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    file = os.fdopen(os.open(path, flags, 0o600), "r+b")
    try:
        _lock(file)
    except BlockingIOError as error:
        file.close()
        raise RunInUseError(
            f"The scan {run_dir.name} is running in another amberowl. Close it there first."
        ) from error
    except OSError:
        # Some network drives have no locks. The scan must still be possible there.
        logger.warning("could not lock %s", path, exc_info=True)
    _held[path] = file


def release_runs() -> None:
    """Let other processes run the scans of this one."""
    while _held:
        _held.popitem()[1].close()


__all__ = ["RunInUseError", "lock_run", "release_runs"]
