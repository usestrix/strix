# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Tests for tying sandbox processes to the agent that started them."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from agents.sandbox.types import ExecResult
from agents.tool_context import ToolContext

from strix.agents import factory
from strix.core import execution
from strix.core.agent_processes import (
    AGENT_ID_ENV,
    KEEP_PROCESSES_KEY,
    reap_agent_processes,
    tag_command,
)
from strix.core.agents import AgentCoordinator
from strix.tools.agents_graph.tools import agent_finish, stop_agent
from tests.test_agent_factory_shell import _capturing_exec_tool


class _LocalSession:
    """Runs sandbox exec calls on this machine."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    async def exec(self, *command: str, **_kwargs: Any) -> ExecResult:
        self.calls.append(command)
        proc = await asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        return ExecResult(stdout=stdout, stderr=stderr, exit_code=proc.returncode or 0)


class _BrokenSession:
    async def exec(self, *_command: str, **_kwargs: Any) -> ExecResult:
        raise RuntimeError("sandbox unreachable")


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


TAG = f"exec env {AGENT_ID_ENV}=a1b2c3d4"


def _tool_context(tool_name: str, context: dict[str, Any]) -> ToolContext[Any]:
    return ToolContext(
        context=context, tool_name=tool_name, tool_call_id="call-1", tool_arguments="{}"
    )


@pytest.mark.parametrize(
    ("cmd", "shell", "agent_id", "expected"),
    [
        ("ls", "bash", "a1b2c3d4", f"{TAG} bash -c ls"),
        ("echo 'a b'", "/bin/sh", "a1b2c3d4", f"{TAG} /bin/sh -c 'echo '\"'\"'a b'\"'\"''"),
        ("ls", "python3", "a1b2c3d4", "ls"),
        ("ls", None, "a1b2c3d4", "ls"),
        ("ls", "bash", None, "ls"),
        ("ls", "bash", "", "ls"),
        ("ls", "bash", "x; rm -rf /", "ls"),
    ],
)
def test_tag_command(cmd: str, shell: Any, agent_id: Any, expected: str) -> None:
    assert tag_command(cmd, shell, agent_id) == expected


@pytest.mark.skipif(sys.platform == "win32", reason="needs a real bash, as in the sandbox")
def test_a_tagged_command_does_not_run_when_its_workdir_is_missing(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    tagged = tag_command(f"echo first\ntouch {marker}", "bash", "a1b2c3d4")

    subprocess.run(  # noqa: S603
        ["bash", "-c", f"cd {tmp_path}/missing && {tagged}"],  # noqa: S607
        check=False,
        capture_output=True,
    )

    assert not marker.exists()


@pytest.mark.parametrize(("login", "flag"), [(None, "-lc"), (True, "-lc"), (False, "-c")])
@pytest.mark.asyncio
async def test_exec_command_is_tagged_with_the_calling_agent(login: Any, flag: str) -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))
    args = {"cmd": "echo hi"} if login is None else {"cmd": "echo hi", "login": login}

    await wrapped.on_invoke_tool(
        _tool_context("exec_command", {"agent_id": "a1b2c3d4"}), json.dumps(args)
    )

    sent = json.loads(captured["raw_input"])
    assert sent["cmd"] == f"{TAG} bash {flag} 'echo hi'"
    assert sent["login"] is False


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("setsid") is None,
    reason="needs /proc and setsid",
)
@pytest.mark.asyncio
async def test_reap_stops_the_processes_of_that_agent_only() -> None:
    def launch(agent_id: str, cmd: str = "setsid nohup sleep 300") -> int:
        tagged = tag_command(f"{cmd} >/dev/null 2>&1 & echo $!", "bash", agent_id)
        return int(subprocess.check_output(["bash", "-c", tagged]).decode().strip())  # noqa: S603, S607

    mine = [launch("reaptest01"), launch("reaptest01", "(while true; do sleep 300; done)")]
    others = [launch("reaptest02"), launch("reaptest011")]
    try:
        # The detached sleep, plus the shell running the loop and its sleep.
        assert await reap_agent_processes(_LocalSession(), "reaptest01") == 3
        assert not any(_alive(pid) for pid in mine)
        assert all(_alive(pid) for pid in others)
        assert await reap_agent_processes(_LocalSession(), "reaptest01") == 0
    finally:
        for pid in mine + others:
            with contextlib.suppress(OSError):
                os.kill(pid, 9)


@pytest.mark.asyncio
async def test_reap_survives_an_unreachable_sandbox() -> None:
    assert await reap_agent_processes(_BrokenSession(), "a1b2c3d4") is None
    assert await reap_agent_processes(None, "a1b2c3d4") is None
    assert await reap_agent_processes(_LocalSession(), "bad id") is None


async def _child(status: str) -> tuple[AgentCoordinator, dict[str, Any], _LocalSession]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.set_status("child", status)
    session = _LocalSession()
    context = {
        "agent_id": "child",
        "parent_id": "root",
        "sandbox_session": session,
        "coordinator": coordinator,
    }
    return coordinator, context, session


@pytest.mark.parametrize(
    ("status", "overrides", "shutting_down", "reaped"),
    [
        ("completed", {}, False, True),
        ("stopped", {}, False, True),
        ("failed", {}, False, True),
        ("crashed", {}, False, True),
        ("running", {}, False, False),
        ("waiting", {}, False, False),
        ("budget_paused", {}, False, False),
        ("completed", {"parent_id": None}, False, False),
        ("completed", {KEEP_PROCESSES_KEY: True}, False, False),
        ("completed", {}, True, False),
    ],
)
@pytest.mark.asyncio
async def test_only_an_ended_child_is_reaped(
    status: str, overrides: dict[str, Any], shutting_down: bool, reaped: bool
) -> None:
    coordinator, context, session = await _child(status)
    coordinator.is_shutting_down = shutting_down

    await execution._reap_ended_child(coordinator, {**context, **overrides}, "child")

    assert [call[-2] for call in session.calls] == ([f"{AGENT_ID_ENV}=child"] if reaped else [])


@pytest.mark.parametrize("keep", [False, True])
@pytest.mark.asyncio
async def test_agent_finish_records_the_keep_choice(keep: bool) -> None:
    coordinator, context, session = await _child("running")

    await agent_finish.on_invoke_tool(
        _tool_context("agent_finish", context),
        json.dumps({"result_summary": "done", "keep_background_processes": keep}),
    )
    await execution._reap_ended_child(coordinator, context, "child")

    assert len(session.calls) == (0 if keep else 1)


@pytest.mark.parametrize(
    ("status", "woken", "reaped"),
    [("waiting", False, True), ("running", False, False), ("waiting", True, False)],
)
@pytest.mark.asyncio
async def test_stop_agent_reaps_a_parked_child(status: str, woken: bool, reaped: bool) -> None:
    coordinator, context, session = await _child(status)
    if woken:
        coordinator.pending_counts["child"] = 1

    await stop_agent.on_invoke_tool(
        _tool_context("stop_agent", {**context, "agent_id": "root", "parent_id": None}),
        json.dumps({"target_agent_id": "child"}),
    )

    assert len(session.calls) == (1 if reaped else 0)
