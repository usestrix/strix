"""A timed-out sandbox command stops only itself.

The SDK's cleanup runs ``pkill -f`` with the command line as the pattern. A
script containing ``||`` is then a regular expression with an empty
alternative, which matches every process in the sandbox.
"""

from __future__ import annotations

import subprocess
import time
from typing import Any
from unittest.mock import MagicMock

import pytest
from agents.sandbox.errors import ExecTimeoutError

from strix.runtime.docker_client import _KILL_EXACT_SCRIPT, StrixDockerSandboxSession


_SCRIPT = "command -v sleep >/dev/null || exit 3\nsleep 60 || exit 4\n"


def _alive(proc: subprocess.Popen[bytes]) -> bool:
    return proc.poll() is None


def test_kill_script_signals_only_the_exact_command() -> None:
    target = subprocess.Popen(["sh", "-c", _SCRIPT])  # noqa: S603, S607
    bystander = subprocess.Popen(["sh", "-c", "sleep 61 || exit 4"])  # noqa: S607
    try:
        time.sleep(0.3)
        subprocess.run(  # noqa: S603
            ["sh", "-c", _KILL_EXACT_SCRIPT, "kill-exact", f"sh -c {_SCRIPT}"],  # noqa: S607
            check=True,
            timeout=30,
        )
        target.wait(timeout=5)
        assert target.returncode == -15
        children = subprocess.run(
            ["pgrep", "-x", "-f", "sleep 60"],  # noqa: S607
            check=False,
            capture_output=True,
        )
        assert children.stdout.strip() == b""
        assert _alive(bystander)
    finally:
        for proc in (target, bystander):
            if _alive(proc):
                proc.kill()
            proc.wait()


def _session(exec_run: Any) -> StrixDockerSandboxSession:
    session = StrixDockerSandboxSession.__new__(StrixDockerSandboxSession)
    container = MagicMock()
    container.exec_run.side_effect = exec_run
    object.__setattr__(session, "_container", container)
    return session


@pytest.mark.asyncio
async def test_timeout_never_runs_a_pattern_kill() -> None:
    calls: list[list[str]] = []

    def exec_run(*, cmd: list[str], **_: Any) -> Any:
        calls.append(cmd)
        if len(calls) == 1:
            time.sleep(0.5)
        return MagicMock(output=(b"", b""), exit_code=0)

    session = _session(exec_run)
    cmd = ["sh", "-c", _SCRIPT]
    with pytest.raises(ExecTimeoutError):
        await session._exec_run(
            cmd=cmd,
            workdir=None,
            user=None,
            timeout=0.05,
            command_for_errors=tuple(cmd),
            kill_on_timeout=True,
        )

    assert len(calls) == 2
    assert calls[1] == ["sh", "-c", _KILL_EXACT_SCRIPT, "kill-exact", " ".join(cmd)]
    assert not any("pkill" in part for part in calls[1])
