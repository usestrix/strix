from __future__ import annotations

import asyncio
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from agents import ModelSettings

import strix.tools.notes.tools as notes_tools
import strix.tools.todo.tools as todo_tools
from strix.config.settings import ActionApprovalSettings, Settings
from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.engine import ENGINE_KEY
from strix.llm.claude_code.engine import ClaudeCodeEngine
from strix.llm.claude_code.process import live_worker_pids
from strix.runtime import session_manager


def _wire_runner(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)

    settings = types.SimpleNamespace(
        action_approvals=ActionApprovalSettings(),
        llm=types.SimpleNamespace(
            model="openai/gpt-4o",
            reasoning_effort="high",
            force_required_tool_choice=False,
            parallel_tool_calls=False,
            timeout=300,
            prompt_cache=True,
            extra_headers=None,
            extra_body=None,
        ),
        runtime=types.SimpleNamespace(max_context_images=3),
        telemetry=types.SimpleNamespace(run_record_timings=False),
    )
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _settings: None)
    monkeypatch.setattr(
        runner, "uses_chat_completions_tool_schema", lambda _model, _settings: False
    )
    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _state_dir: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _state_dir: None)

    async def _create_or_reuse(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"client": object(), "session": object(), "caido_client": None}

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "build_root_task", lambda _scan_config: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _scan_config: {})
    monkeypatch.setattr(runner, "render_scope_prompt", lambda _scope: "")
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_strix_agent", lambda **_kwargs: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: object())
    monkeypatch.setattr(runner, "open_agent_session", lambda _root_id, _db: object())


def _root_status(coordinator: AgentCoordinator) -> str:
    roots = [aid for aid, parent in coordinator.parent_of.items() if parent is None]
    assert len(roots) == 1
    return coordinator.statuses[roots[0]]


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, asyncio.CancelledError])
@pytest.mark.asyncio
async def test_user_interrupt_leaves_the_root_running_for_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, interrupt: type[BaseException]
) -> None:
    _wire_runner(monkeypatch, tmp_path)

    async def _interrupt(*_args: Any, **_kwargs: Any) -> None:
        raise interrupt()

    monkeypatch.setattr(runner, "run_agent_loop", _interrupt)
    coordinator = AgentCoordinator()

    with pytest.raises(interrupt):
        await runner.run_strix_scan(
            scan_config={"targets": [], "scan_mode": "deep"},
            scan_id="scan-test",
            image="img",
            coordinator=coordinator,
        )

    assert _root_status(coordinator) == "running"


@pytest.mark.asyncio
async def test_a_real_crash_still_marks_root_failed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _wire_runner(monkeypatch, tmp_path)

    async def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner, "run_agent_loop", _boom)
    coordinator = AgentCoordinator()

    with pytest.raises(RuntimeError, match="boom"):
        await runner.run_strix_scan(
            scan_config={"targets": [], "scan_mode": "deep"},
            scan_id="scan-test",
            image="img",
            coordinator=coordinator,
        )

    assert _root_status(coordinator) == "failed"


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, asyncio.CancelledError])
@pytest.mark.asyncio
async def test_claude_code_interrupt_closes_engine_before_sandbox_and_reaps_workers(  # noqa: PLR0915
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, interrupt: type[BaseException]
) -> None:
    """WP7: on interrupt, ClaudeCodeEngine.aclose() runs before sandbox cleanup with no orphans."""
    fake_bin = Path(__file__).parent / "fixtures" / "fake_claude.py"
    scenario = {
        "steps": [
            {"op": "expect", "type": "control_request", "subtype": "initialize"},
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {"op": "spawn_child"},
            {"op": "hang"},
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("STRIX_LLM", "claude-code/haiku")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(fake_bin))

    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path / ".state")
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)
    monkeypatch.setattr(runner, "load_settings", Settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _settings: None)
    monkeypatch.setattr(runner, "uses_chat_completions_tool_schema", lambda _model, _settings: True)
    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _state_dir: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _state_dir: None)

    order: list[str] = []

    async def _create_or_reuse(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"client": object(), "session": object(), "caido_client": None}

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("sandbox_cleanup")

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "build_root_task", lambda _scan_config: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _scan_config: {})
    monkeypatch.setattr(runner, "render_scope_prompt", lambda _scope: "")
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())

    class _StubAgent:
        def __init__(self) -> None:
            self.name = "Root Agent"
            self.instructions = "ROOT"
            self.tools: list[Any] = []
            self.capabilities: list[Any] = []
            self.run_as = None

    monkeypatch.setattr(runner, "build_strix_agent", lambda **_kwargs: _StubAgent())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: _StubAgent())

    original_init = ClaudeCodeEngine.__init__
    original_aclose = ClaudeCodeEngine.aclose

    def _patched_init(self: ClaudeCodeEngine, *args: Any, **kwargs: Any) -> None:
        kwargs["command_prefix"] = [sys.executable]
        original_init(self, *args, **kwargs)

    async def _patched_aclose(self: ClaudeCodeEngine) -> None:
        order.append("engine_aclose")
        await original_aclose(self)

    monkeypatch.setattr(ClaudeCodeEngine, "__init__", _patched_init)
    monkeypatch.setattr(ClaudeCodeEngine, "aclose", _patched_aclose)

    worker_pids: list[int] = []
    child_pids: list[int] = []

    async def _spawn_and_interrupt(
        *, agent: Any, run_config: Any, context: dict[str, Any], session: Any, **_kwargs: Any
    ) -> None:
        engine = context[ENGINE_KEY]
        stream = engine.run_streamed(
            agent,
            input="Begin.",
            run_config=run_config,
            context=context,
            max_turns=3,
            session=session,
            hooks=None,
        )
        # Start the real fake-claude worker and wait until it spawns a grandchild.
        worker = engine._workers[context["agent_id"]]
        await worker.ensure_started(run_config, 3)
        assert worker.process is not None and worker.process.pid is not None
        worker_pids.append(worker.process.pid)
        await worker.send_user([{"type": "text", "text": "Begin."}])
        async for msg in worker.receive_turn():
            if getattr(msg, "subtype", None) == "fake_child":
                child_pids.append(int(msg.raw["pid"]))
                break
        assert stream is not None
        raise interrupt()

    monkeypatch.setattr(runner, "run_agent_loop", _spawn_and_interrupt)
    coordinator = AgentCoordinator()

    with pytest.raises(interrupt):
        await runner.run_strix_scan(
            scan_config={"targets": [], "scan_mode": "deep"},
            scan_id="scan-cc-int",
            image="img",
            coordinator=coordinator,
        )

    assert _root_status(coordinator) == "running"
    assert order == ["engine_aclose", "sandbox_cleanup"]
    assert worker_pids and child_pids
    for _ in range(20):
        if not _pid_alive(worker_pids[0]) and not _pid_alive(child_pids[0]):
            break
        await asyncio.sleep(0.05)
    assert not _pid_alive(worker_pids[0])
    assert not _pid_alive(child_pids[0])
    assert worker_pids[0] not in live_worker_pids()
