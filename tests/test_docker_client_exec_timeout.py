"""A timed-out sandbox command stops only itself.

The SDK's cleanup runs ``pkill -f`` with the command line as the pattern. A
script containing ``||`` is then a regular expression with an empty
alternative, which matches every process in the sandbox.
"""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import MagicMock

import pytest
from agents.sandbox.errors import ExecTimeoutError

from strix.runtime.docker_client import StrixDockerSandboxSession


_SCRIPT = "command -v sleep >/dev/null || exit 3\nsleep 60 || exit 4\n"


def _session(calls: list[list[str]], delay: float = 0.0) -> StrixDockerSandboxSession:
    def exec_run(*, cmd: list[str], **_: Any) -> Any:
        calls.append(cmd)
        time.sleep(delay)
        return MagicMock(output=(b"out", b""), exit_code=0)

    session = StrixDockerSandboxSession.__new__(StrixDockerSandboxSession)
    container = MagicMock()
    container.exec_run.side_effect = exec_run
    object.__setattr__(session, "_container", container)
    return session


async def _run(session: StrixDockerSandboxSession, timeout: float | None, *, kill: bool) -> Any:
    cmd = ["sh", "-c", _SCRIPT]
    return await session._exec_run(
        cmd=cmd,
        workdir=None,
        user=None,
        timeout=timeout,
        command_for_errors=tuple(cmd),
        kill_on_timeout=kill,
    )


@pytest.mark.asyncio
async def test_command_runs_under_timeout_just_past_its_deadline() -> None:
    calls: list[list[str]] = []
    result = await _run(_session(calls), 24.5, kill=True)
    assert result.stdout == b"out"
    assert calls == [["timeout", "-k", "5", "26", "sh", "-c", _SCRIPT]]


@pytest.mark.asyncio
async def test_timeout_runs_no_cleanup_command() -> None:
    calls: list[list[str]] = []
    with pytest.raises(ExecTimeoutError):
        await _run(_session(calls, delay=0.5), 0.05, kill=True)
    assert len(calls) == 1


@pytest.mark.parametrize(("timeout", "kill"), [(None, True), (5.0, False)])
@pytest.mark.asyncio
async def test_command_is_left_alone_without_a_deadline_to_enforce(
    timeout: float | None, kill: bool
) -> None:
    calls: list[list[str]] = []
    await _run(_session(calls), timeout, kill=kill)
    assert calls == [["sh", "-c", _SCRIPT]]
