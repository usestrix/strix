"""Finish Android emulator cleanup after the owning MCP process exits, including SIGKILL."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from strix.android.emulator import command
from strix.report.writer import atomic_write_text


def _is_zombie(pid: int) -> bool:
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.is_file():
        with contextlib.suppress(OSError):
            parts = proc_stat.read_text(errors="replace").rsplit(")", 1)
            if len(parts) == 2 and parts[1].strip().startswith("Z"):
                return True
        return False
    if sys.platform != "win32":
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            result = subprocess.run(  # noqa: S603
                ["ps", "-o", "stat=", "-p", str(pid)],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            stat = result.stdout.strip()
            return not stat or stat.startswith("Z")
    return False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return not _is_zombie(pid)
    except OSError:
        return False
    return not _is_zombie(pid)


def _terminate_pid(pid: int, *, grace_seconds: float = 10.0) -> None:
    if not _pid_alive(pid):
        return
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return
        time.sleep(0.2)
    kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
    with contextlib.suppress(OSError):
        os.kill(pid, kill_sig)
    kill_deadline = time.monotonic() + 5.0
    while time.monotonic() < kill_deadline:
        if not _pid_alive(pid):
            return
        time.sleep(0.2)
    if _pid_alive(pid):
        raise ValueError(f"Android emulator process {pid} remained alive after kill")


def reap(state: Path) -> int:
    # EOF means the owner closed its writer or died. The reaper is in a separate
    # process group, so the MCP client's short SIGTERM/SIGKILL grace cannot kill it.
    while os.read(0, 1):
        pass
    metadata = json.loads(state.read_text())
    metadata.update(status="closing", cleanup="pending")
    atomic_write_text(state, json.dumps(metadata, indent=2))
    try:
        cleanup_cmd = metadata.get("cleanup_command")
        emulator_pid = metadata.get("emulator_pid")
        cmd_error: Exception | None = None
        if cleanup_cmd:
            try:
                command(cleanup_cmd, dict(os.environ), 60)
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                cmd_error = error
        if isinstance(emulator_pid, int):
            _terminate_pid(emulator_pid)
        elif cmd_error is not None:
            raise cmd_error
        metadata.update(status="closed", cleanup="removed")
        metadata.pop("cleanup_error", None)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        metadata.update(cleanup="unconfirmed", cleanup_error=str(error))
        return 1
    finally:
        atomic_write_text(state, json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(reap(Path(sys.argv[1])))
