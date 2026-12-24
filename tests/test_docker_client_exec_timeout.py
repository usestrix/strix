"""A timed-out sandbox command ends itself; no cleanup command searches for it."""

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
async def test_timed_out_command_runs_under_timeout_with_no_cleanup() -> None:
    calls: list[list[str]] = []
    with pytest.raises(ExecTimeoutError):
        await _run(_session(calls, delay=0.5), 0.05, kill=True)
    assert calls == [["timeout", "-k", "5", "2", "sh", "-c", _SCRIPT]]


@pytest.mark.parametrize(("timeout", "kill"), [(None, True), (5.0, False)])
@pytest.mark.asyncio
async def test_command_without_a_deadline_to_enforce_is_not_wrapped(
    timeout: float | None, kill: bool
) -> None:
    calls: list[list[str]] = []
    await _run(_session(calls), timeout, kill=kill)
    assert calls == [["sh", "-c", _SCRIPT]]
