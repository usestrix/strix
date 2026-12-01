"""Prompt parity, caching, host note and compaction hook tests (design §2.3-2.4, §5, WP6)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import pytest
from agents import RunConfig, RunContextWrapper
from agents.sandbox.manifest import Manifest
from agents.sandbox.runtime_agent_preparation import clone_capabilities, prepare_sandbox_agent
from agents.sandbox.types import User
from agents.tool import FunctionTool

from strix.agents.factory import build_strix_agent, render_sdk_instructions
from strix.agents.prompt import CACHE_POINT, render_system_prompt
from strix.config.settings import Settings
from strix.core.agents import AgentCoordinator
from strix.core.engine import ENGINE_KEY
from strix.core.execution import run_agent_loop
from strix.llm.claude_code.engine import (
    POST_COMPACT_CALLBACK,
    POST_TOOL_USE_CALLBACK,
    PRE_COMPACT_CALLBACK,
    ClaudeCodeEngine,
)
from strix.llm.claude_code.usage import UsageMeter
from strix.llm.compaction import _CHECKPOINT_TAG, _SUMMARY_INSTRUCTIONS
from strix.report.state import ReportState, set_global_report_state


if TYPE_CHECKING:
    from collections.abc import Iterator


FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"


@pytest.fixture(autouse=True)
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="cc-wp6-test")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _fake_sandbox_session() -> Any:
    """Minimal sandbox session stub matching what SDK capability binding & preparation read."""
    session = Mock()
    session.supports_pty.return_value = True
    session.state = Mock()
    session.state.manifest = Manifest(root="/workspace")
    return session


# -- prompt parity (SDK-composed instructions, byte-equal minus <cache_point>) --------------


@pytest.mark.parametrize(
    ("is_root", "is_whitebox", "is_diff_scoped", "skills"),
    [
        (True, False, False, []),
        (False, False, False, ["xss"]),
        (True, True, False, []),
        (False, True, True, ["sql_injection"]),
    ],
)
async def test_system_prompt_file_matches_sdk_composed_instructions_byte_for_byte(
    tmp_path: Path,
    is_root: bool,
    is_whitebox: bool,
    is_diff_scoped: bool,
    skills: list[str],
) -> None:
    """WP6: written system_prompt.md equals SDK prepare_sandbox_agent output minus <cache_point>."""
    agent = build_strix_agent(
        name="Root Agent" if is_root else "Child Agent",
        skills=skills,
        is_root=is_root,
        scan_mode="quick",
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        chat_completions_tools=True,
        strict_tool_schemas=False,
        llm_backend="claude_code",
    )
    sandbox = _fake_sandbox_session()

    # Reference: what the SDK runner itself prepares and resolves.
    caps = clone_capabilities(agent.capabilities)
    user = User(name=agent.run_as) if isinstance(agent.run_as, str) else agent.run_as
    for cap in caps:
        cap.bind(sandbox)
        cap.bind_run_as(user)
    sdk_prepared = prepare_sandbox_agent(agent=agent, session=sandbox, capabilities=caps)
    sdk_prompt = await sdk_prepared.get_system_prompt(RunContextWrapper(context={}))
    assert sdk_prompt is not None
    assert CACHE_POINT in sdk_prompt
    expected = sdk_prompt.replace(CACHE_POINT, "")

    # Direct helper check.
    helper_rendered = await render_sdk_instructions(agent, sandbox)
    assert helper_rendered == sdk_prompt

    # Engine write_system_prompt check.
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    prompt_path = await engine.write_system_prompt("agent-1", agent, sandbox)
    written = prompt_path.read_text(encoding="utf-8")

    assert CACHE_POINT not in written
    assert written == expected
    # Sanity: includes SDK sandbox sections, Strix agent instructions, and capability text.
    assert "# Agent instructions" in written
    assert "# Filesystem" in written


# -- backend-gated host & tool-prefix note --------------------------------------------------


def test_host_and_tool_prefix_note_only_for_claude_code_backend() -> None:
    default_prompt = render_system_prompt(scan_mode="quick", is_root=True)
    sdk_prompt = render_system_prompt(scan_mode="quick", is_root=True, llm_backend="sdk")
    cc_prompt = render_system_prompt(scan_mode="quick", is_root=True, llm_backend="claude_code")

    assert default_prompt == sdk_prompt
    assert "orchestrator host, not your sandbox" not in default_prompt
    assert "<runtime_environment_note>" not in default_prompt
    assert "orchestrator host, not your sandbox" in cc_prompt
    assert "mcp__strix__<tool>" in cc_prompt


# -- PreCompact / PostCompact hooks & compact_boundary --------------------------------------


def test_engine_registers_post_tool_use_and_compaction_hooks(tmp_path: Path) -> None:
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    hooks = engine.hooks()
    assert hooks["PostToolUse"][0]["hookCallbackIds"] == [POST_TOOL_USE_CALLBACK]
    assert hooks["PreCompact"] == [{"matcher": "*", "hookCallbackIds": [PRE_COMPACT_CALLBACK]}]
    assert hooks["PostCompact"] == [{"matcher": "*", "hookCallbackIds": [POST_COMPACT_CALLBACK]}]


async def test_precompact_and_postcompact_hooks_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PreCompact replies with Strix's compaction template in systemMessage (verified R4);
    PostCompact writes a <conversation-checkpoint> to the mirror without making it pending;
    compact_boundary emits a status notice."""
    status_notices: list[str] = []
    compact_summary = "## Objective\nTest /login\n## Vulnerabilities & Findings\n- SQLi on /login"

    scenario = {
        "steps": [
            {
                "op": "expect",
                "type": "control_request",
                "subtype": "initialize",
                "match": {
                    "request": {
                        "hooks": {
                            "PreCompact": [
                                {"matcher": "*", "hookCallbackIds": [PRE_COMPACT_CALLBACK]}
                            ],
                            "PostCompact": [
                                {"matcher": "*", "hookCallbackIds": [POST_COMPACT_CALLBACK]}
                            ],
                        }
                    }
                },
            },
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "control",
                "requests": [
                    {
                        "subtype": "hook_callback",
                        "callback_id": PRE_COMPACT_CALLBACK,
                        "input": {
                            "hook_event_name": "PreCompact",
                            "trigger": "auto",
                            "custom_instructions": None,
                        },
                        "expect": {
                            "subtype": "success",
                            "response": {"systemMessage": _SUMMARY_INSTRUCTIONS},
                        },
                    }
                ],
            },
            {
                "op": "emit",
                "message": {
                    "type": "system",
                    "subtype": "compact_boundary",
                    "compact_metadata": {
                        "trigger": "auto",
                        "pre_tokens": 180000,
                        "post_tokens": 12000,
                    },
                },
            },
            {
                "op": "control",
                "requests": [
                    {
                        "subtype": "hook_callback",
                        "callback_id": POST_COMPACT_CALLBACK,
                        "input": {
                            "hook_event_name": "PostCompact",
                            "trigger": "auto",
                            "compact_summary": compact_summary,
                        },
                        "expect": {"subtype": "success", "response": {}},
                    }
                ],
            },
            {
                "op": "assistant",
                "id": "m_fin",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "c_fin",
                        "name": "mcp__strix__finish_scan",
                        "input": {},
                    }
                ],
            },
            {
                "op": "control",
                "requests": [
                    {
                        "subtype": "mcp_message",
                        "server_name": "strix",
                        "message": {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "finish_scan",
                                "arguments": {},
                                "_meta": {"claudecode/toolUseId": "c_fin"},
                            },
                        },
                        "expect": {"response": {"mcp_response": {"result": {"isError": False}}}},
                    }
                ],
            },
            {
                "op": "control",
                "requests": [
                    {
                        "subtype": "hook_callback",
                        "callback_id": POST_TOOL_USE_CALLBACK,
                        "tool_use_id": "c_fin",
                        "input": {"hook_event_name": "PostToolUse"},
                        "expect": {"subtype": "success", "response": {"continue": False}},
                    }
                ],
            },
            {"op": "result", "stop_reason": "tool_use", "result": ""},
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)

    async def _finish(ctx: Any, _raw: str) -> str:
        await coordinator.set_status(ctx.context["agent_id"], "completed")
        return json.dumps({"success": True, "scan_completed": True})

    finish_tool = FunctionTool(
        name="finish_scan",
        description="finish",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=_finish,
        strict_json_schema=False,
    )

    class _StubAgent:
        def __init__(self) -> None:
            self.name = "Root Agent"
            self.instructions = "PROMPT"
            self.tools = [finish_tool]
            self.capabilities: list[Any] = []
            self.run_as = None

    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
        status_sink=status_notices.append,
    )
    session = engine.open_session("root", agents_db)
    try:
        await run_agent_loop(
            agent=_StubAgent(),
            initial_input="Begin.",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                ENGINE_KEY: engine,
            },
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=session,
        )
        items = await session.get_items()
        pending = await session.take_pending()
    finally:
        await engine.aclose()
        session.close()

    assert coordinator.statuses["root"] == "completed"
    # Checkpoint item was written to the mirror for the viewer/TUI...
    checkpoints = [
        item
        for item in items
        if isinstance(item, dict)
        and item.get("role") == "user"
        and str(item.get("content", "")).startswith(_CHECKPOINT_TAG)
    ]
    assert len(checkpoints) == 1
    assert "SQLi on /login" in str(checkpoints[0]["content"])
    # ...and is NOT returned as pending for a future Claude Code turn.
    assert pending == []
    # compact_boundary reached the status sink.
    assert any("180000" in notice and "12000" in notice for notice in status_notices)


# -- autocompact mapping --------------------------------------------------------------------


def test_autocompact_settings_mapping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_AUTOCOMPACT", "150000")
    monkeypatch.setenv("STRIX_CONTEXT_AUTO_COMPACT", "false")
    settings = Settings()
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        settings=settings,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    assert engine.env["DISABLE_AUTO_COMPACT"] == "1"
    argv = engine.worker_argv(tmp_path / "sys.md", max_turns=5, session_id="sid-1")
    assert argv[argv.index("--autocompact") + 1] == "150000"
    assert "--append-system-prompt-file" not in argv
