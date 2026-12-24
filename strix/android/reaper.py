"""Finish device cleanup after the owning MCP process exits, including SIGKILL."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from strix.android.redroid import command
from strix.report.writer import atomic_write_text


def reap(read_fd: int, state: Path) -> int:
    # EOF means the owner closed its writer or died. The reaper is in a separate
    # process group, so the MCP client's short SIGTERM/SIGKILL grace cannot kill it.
    with os.fdopen(read_fd, "rb") as pipe:
        while pipe.read(1):
            pass
    metadata = json.loads(state.read_text())
    metadata.update(status="closing", cleanup="pending")
    atomic_write_text(state, json.dumps(metadata, indent=2))
    try:
        command(metadata["cleanup_command"], dict(os.environ), 120)
        metadata.update(status="closed", cleanup="removed")
        metadata.pop("cleanup_error", None)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        metadata.update(cleanup="unconfirmed", cleanup_error=str(error))
        return 1
    finally:
        atomic_write_text(state, json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(reap(int(sys.argv[1]), Path(sys.argv[2])))
