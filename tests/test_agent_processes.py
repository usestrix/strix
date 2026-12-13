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


def test_tag_command_starts_a_posix_shell_carrying_the_agent_id() -> None:
    assert tag_command("ls", "bash", "a1b2c3d4") == f"exec env {AGENT_ID_ENV}=a1b2c3d4 bash -c ls"
    assert tag_command("echo 'a b'", "/bin/sh", "a1b2c3d4") == (
        f"exec env {AGENT_ID_ENV}=a1b2c3d4 /bin/sh -c 'echo '\"'\"'a b'\"'\"''"
    )


def test_a_tagged_command_does_not_run_when_its_workdir_is_missing(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    tagged = tag_command(f"echo first\ntouch {marker}", "bash", "a1b2c3d4")

    subprocess.run(  # noqa: S603
        ["bash", "-c", f"cd {tmp_path}/missing && {tagged}"],  # noqa: S607
        check=False,
        capture_output=True,
    )

    assert not marker.exists()


@pytest.mark.parametrize(
    ("shell", "agent_id"),
    [("python3", "a1b2c3d4"), ("bash", None), ("bash", "x; rm -rf /"), ("bash", ""), (None, "a1")],
)
def test_tag_command_leaves_other_commands_untouched(shell: Any, agent_id: Any) -> None:
    assert tag_command("ls", shell, agent_id) == "ls"


@pytest.mark.asyncio
async def test_exec_command_is_tagged_with_the_calling_agent() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))
    ctx = ToolContext(
        context={"agent_id": "a1b2c3d4"},
        tool_name="exec_command",
        tool_call_id="call-1",
        tool_arguments="{}",
    )

    await wrapped.on_invoke_tool(ctx, json.dumps({"cmd": "echo hi"}))

    sent = json.loads(captured["raw_input"])
    assert sent["cmd"] == f"exec env {AGENT_ID_ENV}=a1b2c3d4 bash -lc 'echo hi'"
    assert sent["login"] is False

    await wrapped.on_invoke_tool(ctx, json.dumps({"cmd": "echo hi", "login": False}))

    assert json.loads(captured["raw_input"])["cmd"] == (
        f"exec env {AGENT_ID_ENV}=a1b2c3d4 bash -c 'echo hi'"
    )


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("setsid") is None,
    reason="needs /proc and setsid",
)
@pytest.mark.asyncio
async def test_reap_stops_detached_processes_of_that_agent_only() -> None:
    def launch(agent_id: str) -> int:
        cmd = tag_command("setsid nohup sleep 300 >/dev/null 2>&1 & echo $!", "bash", agent_id)
        return int(subprocess.check_output(["bash", "-c", cmd]).decode().strip())  # noqa: S603, S607

    mine, sibling, prefix_twin = launch("reaptest01"), launch("reaptest02"), launch("reaptest011")
    try:
        assert await reap_agent_processes(_LocalSession(), "reaptest01") == 1
        assert not _alive(mine)
        assert _alive(sibling)
        assert _alive(prefix_twin)
        assert await reap_agent_processes(_LocalSession(), "reaptest01") == 0
    finally:
        for pid in (mine, sibling, prefix_twin):
            with contextlib.suppress(OSError):
                os.kill(pid, 9)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc")
@pytest.mark.asyncio
async def test_reap_stops_a_background_loop_run_by_the_shell_itself() -> None:
    cmd = tag_command(
        "(while true; do sleep 300; done) >/dev/null 2>&1 & echo $!", "bash", "reaptest03"
    )
    loop = int(subprocess.check_output(["bash", "-c", cmd]).decode().strip())  # noqa: S603, S607
    try:
        assert await reap_agent_processes(_LocalSession(), "reaptest03") == 2
        assert not _alive(loop)
    finally:
        with contextlib.suppress(OSError):
            os.kill(loop, 9)


@pytest.mark.asyncio
async def test_reap_survives_an_unreachable_sandbox() -> None:
    assert await reap_agent_processes(_BrokenSession(), "a1b2c3d4") is None
    assert await reap_agent_processes(None, "a1b2c3d4") is None
    assert await reap_agent_processes(_LocalSession(), "bad id") is None


async def _ended_child(status: str) -> tuple[AgentCoordinator, dict[str, Any], _LocalSession]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.set_status("child", status)
    session = _LocalSession()
    context = {"agent_id": "child", "parent_id": "root", "sandbox_session": session}
    return coordinator, context, session


@pytest.mark.parametrize("status", ["completed", "stopped", "failed", "crashed"])
@pytest.mark.asyncio
async def test_an_ended_child_is_reaped(status: str) -> None:
    coordinator, context, session = await _ended_child(status)

    await execution._reap_ended_child(coordinator, context, "child")

    assert len(session.calls) == 1
    assert f"{AGENT_ID_ENV}=child" in session.calls[0]


@pytest.mark.parametrize("status", ["running", "waiting", "budget_paused"])
@pytest.mark.asyncio
async def test_an_active_child_keeps_its_processes(status: str) -> None:
    coordinator, context, session = await _ended_child(status)

    await execution._reap_ended_child(coordinator, context, "child")

    assert session.calls == []


@pytest.mark.asyncio
async def test_root_teardown_and_opt_out_are_not_reaped() -> None:
    coordinator, context, session = await _ended_child("completed")

    await execution._reap_ended_child(coordinator, {**context, "parent_id": None}, "child")
    await execution._reap_ended_child(coordinator, {**context, KEEP_PROCESSES_KEY: True}, "child")
    coordinator.is_shutting_down = True
    await execution._reap_ended_child(coordinator, context, "child")

    assert session.calls == []


@pytest.mark.parametrize("keep", [False, True])
@pytest.mark.asyncio
async def test_agent_finish_records_the_keep_choice(keep: bool) -> None:
    coordinator, context, session = await _ended_child("running")
    context["coordinator"] = coordinator
    ctx = ToolContext(
        context=context, tool_name="agent_finish", tool_call_id="call-1", tool_arguments="{}"
    )

    await agent_finish.on_invoke_tool(
        ctx, json.dumps({"result_summary": "done", "keep_background_processes": keep})
    )
    await execution._reap_ended_child(coordinator, context, "child")

    assert context[KEEP_PROCESSES_KEY] is keep
    assert len(session.calls) == (0 if keep else 1)


@pytest.mark.asyncio
async def test_stopping_a_parked_child_reaps_it() -> None:
    coordinator, context, session = await _ended_child("waiting")
    await coordinator.register("busy", "recon", parent_id="root")
    ctx = ToolContext(
        context={**context, "agent_id": "root", "parent_id": None, "coordinator": coordinator},
        tool_name="stop_agent",
        tool_call_id="call-1",
        tool_arguments="{}",
    )

    await stop_agent.on_invoke_tool(ctx, json.dumps({"target_agent_id": "busy"}))
    assert session.calls == []

    await stop_agent.on_invoke_tool(ctx, json.dumps({"target_agent_id": "child"}))
    assert len(session.calls) == 1
    assert f"{AGENT_ID_ENV}=child" in session.calls[0]


@pytest.mark.parametrize("woken_by", ["status", "message"])
@pytest.mark.asyncio
async def test_a_stopped_child_that_was_woken_again_keeps_its_processes(woken_by: str) -> None:
    coordinator, context, session = await _ended_child("stopped")
    if woken_by == "status":
        await coordinator.set_status("child", "running")
    else:
        coordinator.pending_counts["child"] = 1

    await execution.reap_stopped_agents(coordinator, context, ["child"])

    assert session.calls == []
