"""Live contract tests against the real ``claude`` CLI (design §9, WP2).

Opt-in only: they run when selected with ``-m claude_code_live`` *and* a CLI is
resolvable and logged in; otherwise they skip. The capture test spends nothing (a local
server answers 400); the Haiku probe makes three small ``--model haiku`` turns.

    uv run pytest tests/test_claude_code_live.py -m claude_code_live -q
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from agents import RunConfig

from strix.agents import factory
from strix.core.agents import AgentCoordinator
from strix.core.engine import ENGINE_KEY
from strix.core.execution import run_agent_loop
from strix.llm.claude_code import ClaudeCodeProcess
from strix.llm.claude_code import engine as engine_module
from strix.llm.claude_code.engine import ClaudeCodeEngine
from strix.llm.claude_code.protocol import (
    AssistantMessage,
    ResultMessage,
    StreamEvent,
    SystemInit,
    UserMessage,
    hook_matcher,
)
from strix.llm.claude_code.usage import UsageMeter
from strix.report.state import ReportState, set_global_report_state


pytestmark = pytest.mark.claude_code_live

PROMPT = "You are PROBE, a minimal Strix contract-test worker. Use tools exactly as asked."
SLOW_MARKER = "REPORT-TOKEN-7731"
EXEC_SCHEMA = {
    "type": "object",
    "properties": {
        "cmd": {"type": "string", "description": "command"},
        "timeout": {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": None},
    },
    "required": ["cmd"],
    "additionalProperties": False,
}
TOOLS: list[dict[str, Any]] = [
    {
        "name": "exec_command",
        "description": "Run a shell command in the sandbox and return its output.",
        "inputSchema": EXEC_SCHEMA,
        "_meta": {"anthropic/alwaysLoad": True},
    },
    {
        "name": "slow_wait",
        "description": "Wait for sub-agents and return their report.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_meta": {"anthropic/alwaysLoad": True},
    },
    {
        "name": "finish_scan",
        "description": "End the scan.",
        "inputSchema": {
            "type": "object",
            "properties": {"summary": {"type": "string"}},
            "required": ["summary"],
        },
        "_meta": {"anthropic/alwaysLoad": True},
    },
]
# Design §3.1: the full sdk server entry, R3 keys included.
SDK_SERVER = {
    "type": "sdk",
    "name": "strix",
    "timeout": 86400000,
    "alwaysLoad": True,
    "disableAutoBackground": True,
}


def _selected(config: pytest.Config) -> bool:
    return "claude_code_live" in str(config.getoption("-m") or "")


def _resolve_bin() -> str | None:
    override = os.environ.get("STRIX_CLAUDE_CODE_BIN")
    if override:
        return override if os.access(override, os.X_OK) else None
    found = shutil.which("claude")
    if found:
        return found
    root = Path.home() / "Library/Application Support/Claude/claude-code"
    if not root.is_dir():
        return None

    def version(path: Path) -> tuple[int, ...]:
        return tuple(int(x) for x in path.name.split("."))

    versions = [d for d in root.iterdir() if re.fullmatch(r"\d+\.\d+\.\d+", d.name)]
    for vdir in sorted(versions, key=version, reverse=True):
        for candidate in sorted(vdir.glob("*/claude.app/Contents/MacOS/claude")):
            if os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def _worker_env(**extra: str) -> dict[str, str]:
    """The design §2.2 environment, minus anything inherited from a parent Claude Code."""
    drop_prefixes = ("CLAUDE_CODE_", "ANTHROPIC_", "STRIX_", "LLM_", "OPENAI_")
    drop = {"CLAUDECODE", "CLAUDE_PID", "CLAUDE_EFFORT", "CLAUDE_AUTO_BACKGROUND_TASKS"}
    env = {k: v for k, v in os.environ.items() if not k.startswith(drop_prefixes) and k not in drop}
    config_dir = os.environ.get("STRIX_CLAUDE_CODE_CONFIG_DIR")
    if config_dir:
        env["CLAUDE_CONFIG_DIR"] = config_dir
    env.update(
        ENABLE_TOOL_SEARCH="false",
        MCP_TOOL_TIMEOUT="86400000",
        MAX_MCP_OUTPUT_TOKENS="200000",
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
        DISABLE_AUTOUPDATER="1",
        CLAUDE_CODE_DISABLE_AUTO_MEMORY="1",
        CLAUDE_CODE_DISABLE_CLAUDE_MDS="1",
    )
    env.update(extra)
    return env


@pytest.fixture(scope="module")
def claude_bin(pytestconfig: pytest.Config) -> str:
    if not _selected(pytestconfig):
        pytest.skip("live Claude Code tests run only with -m claude_code_live")
    binary = _resolve_bin()
    if binary is None:
        pytest.skip("no claude CLI found")
    try:
        status = subprocess.run(  # noqa: S603 - the resolved claude binary
            [binary, "auth", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            env=_worker_env(),
            check=False,
        )
        logged_in = json.loads(status.stdout).get("loggedIn") is True
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, AttributeError):
        logged_in = False
    if not logged_in:
        pytest.skip("claude CLI is not logged in")
    return binary


def _argv(binary: str, *extra: str) -> list[str]:
    return [
        binary,
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--model",
        "haiku",
        "--effort",
        "low",
        "--system-prompt",
        PROMPT,
        "--tools",
        "",
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        json.dumps({"mcpServers": {"strix": SDK_SERVER}}),
        "--disable-slash-commands",
        "--allowedTools",
        "mcp__strix",
        "--permission-prompts",
        "none",
        "--no-session-persistence",
        *extra,
    ]


class _Server:
    """A minimal sdk MCP server: the three probe tools; records every tools/call."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, server: str, message: dict[str, Any]) -> dict[str, Any] | None:
        assert server == "strix"
        mid = message.get("id")
        method = message.get("method")
        if method == "initialize":
            version = message.get("params", {}).get("protocolVersion", "2025-06-18")
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "strix", "version": "0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = message["params"]
            self.calls.append(params)
            name = params["name"]
            if name == "slow_wait":
                await asyncio.sleep(4)  # well past the 1 s auto-background delay set below
                text = SLOW_MARKER
            elif name == "finish_scan":
                text = "Scan finished."
            else:
                text = f"ran {json.dumps(params.get('arguments'))}: uid=0(root)"
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"content": [{"type": "text", "text": text}], "isError": False},
            }
        if mid is None:
            return None
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown"}}


async def _collect_turn(proc: ClaudeCodeProcess, timeout: float = 120) -> list[Any]:
    async def run() -> list[Any]:
        return [m async for m in proc.receive_turn()]

    return await asyncio.wait_for(run(), timeout)


async def test_haiku_probe_tools_hooks_interrupt_and_r3(  # noqa: PLR0915
    claude_bin: str, tmp_path: Path
) -> None:
    """P1-P3 plus R3, in three small haiku turns on one process.

    Auto-backgrounding is switched *on* (1 s delay) so that only the sdk server's
    ``disableAutoBackground`` key keeps ``slow_wait`` inline.
    """
    server = _Server()
    hooks_seen: list[tuple[str, str | None]] = []

    async def on_hook(
        callback_id: str, hook_input: dict[str, Any], tool_use_id: str | None
    ) -> dict[str, Any]:
        hooks_seen.append((callback_id, tool_use_id))
        assert hook_input.get("hook_event_name") == "PostToolUse"
        return {"continue": False, "stopReason": "lifecycle tool completed"}

    env = _worker_env(CLAUDE_AUTO_BACKGROUND_TASKS="1", CLAUDE_CODE_MCP_AUTO_BACKGROUND_MS="1000")
    proc = ClaudeCodeProcess(
        _argv(claude_bin, "--max-turns", "6"),
        env=env,
        cwd=tmp_path,
        mcp_handler=server,
        hook_handler=on_hook,
    )
    await proc.start()
    try:
        await proc.initialize(
            {"PostToolUse": [hook_matcher("mcp__strix__finish_scan", ["strix_post"])]}, timeout=60
        )

        # Turn 1: slow tool (R3), then the lifecycle tool whose hook ends the turn (P3).
        await proc.send_user(
            "Call slow_wait. Then call finish_scan with summary='probe'. "
            "After finish_scan returns, write a 300-word report."
        )
        turn = await _collect_turn(proc)
        init = turn[0]
        assert isinstance(init, SystemInit)
        assert sorted(init.tools) == [
            f"mcp__strix__{t['name']}" for t in sorted(TOOLS, key=lambda t: t["name"])
        ]
        assert {"name": "strix", "status": "connected"}.items() <= init.mcp_servers[0].items()

        tool_uses = {
            block["id"]: block["name"]
            for m in turn
            if isinstance(m, AssistantMessage)
            for block in m.tool_uses
        }
        assert sorted(tool_uses.values()) == ["mcp__strix__finish_scan", "mcp__strix__slow_wait"]
        # P1: the MCP call carries the Anthropic tool_use id.
        call_ids = [c["_meta"]["claudecode/toolUseId"] for c in server.calls]
        assert sorted(call_ids) == sorted(tool_uses)

        results = {
            block["tool_use_id"]: block
            for m in turn
            if isinstance(m, UserMessage)
            for block in m.tool_results
        }
        slow_id = next(i for i, n in tool_uses.items() if n.endswith("slow_wait"))
        finish_id = next(i for i, n in tool_uses.items() if n.endswith("finish_scan"))
        # R3: the 4 s call was not moved to a background task.
        assert SLOW_MARKER in json.dumps(results[slow_id]["content"])
        assert not results[slow_id].get("is_error")

        # P3: PostToolUse(finish_scan) -> continue:false ends the turn with no model call.
        assert hooks_seen == [("strix_post", finish_id)]
        finish_index = next(
            i
            for i, m in enumerate(turn)
            if isinstance(m, UserMessage)
            and any(b["tool_use_id"] == finish_id for b in m.tool_results)
        )
        assert not any(isinstance(m, AssistantMessage) for m in turn[finish_index:])
        result = turn[-1]
        assert isinstance(result, ResultMessage)
        assert result.stop_reason == "tool_use"
        assert result.total_cost_usd is not None

        # Turn 2: interrupt mid-stream (P2).
        await proc.send_user("Write the numbers 1 to 400, one per line, and nothing else.")

        async def interrupted_turn() -> tuple[dict[str, Any], list[Any]]:
            seen: list[Any] = []
            reply: dict[str, Any] | None = None
            async for message in proc.receive_turn():
                seen.append(message)
                if reply is None and isinstance(message, StreamEvent) and message.text_delta:
                    reply = await proc.interrupt(timeout=30)
            assert reply is not None, "turn ended before any text streamed"
            return reply, seen

        reply, seen = await asyncio.wait_for(interrupted_turn(), 120)
        assert "still_queued" in reply
        assert isinstance(seen[-1], ResultMessage)
        assert seen[-1].result is None or "400" not in seen[-1].result

        # Turn 3: the session still works after the interrupt.
        await proc.send_user("Reply with the single word OK.")
        last = (await _collect_turn(proc))[-1]
        assert isinstance(last, ResultMessage)
        assert last.ok
        assert "OK" in (last.result or "")
        assert proc.session_id == init.session_id
    finally:
        assert await proc.close() == 0


class _CaptureHandler(http.server.BaseHTTPRequestHandler):
    captured: list[dict[str, Any]]

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        if "/messages" in self.path and "count_tokens" not in self.path:
            self.captured.append(json.loads(body))
        self.send_response(400)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(
            b'{"type":"error","error":{"type":"invalid_request_error","message":"capture-only"}}'
        )

    def do_GET(self) -> None:
        self.send_response(404)
        self.end_headers()

    def log_message(self, *_args: Any) -> None:
        return


def _text_blocks(message: dict[str, Any]) -> list[str]:
    content = message.get("content")
    if isinstance(content, str):
        return [content]
    return [b.get("text", "") for b in content if b.get("type") == "text"]


async def test_capture_request_envelope(claude_bin: str, tmp_path: Path) -> None:
    """§2.3 tripwire: what Claude Code adds around Strix's prompt and tools. Spends nothing."""
    captured: list[dict[str, Any]] = []
    handler = type("Handler", (_CaptureHandler,), {"captured": captured})
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    env = _worker_env(ANTHROPIC_BASE_URL=f"http://127.0.0.1:{port}", CLAUDE_CODE_MAX_RETRIES="0")
    proc = ClaudeCodeProcess(
        _argv(claude_bin, "--max-turns", "1"), env=env, cwd=tmp_path, mcp_handler=_Server()
    )
    await proc.start()
    try:
        await proc.initialize(timeout=60)
        await proc.send_user("CAPTURE-USER-TEXT")
        result = (await _collect_turn(proc))[-1]
    finally:
        await proc.close()
        httpd.shutdown()
        httpd.server_close()
    assert isinstance(result, ResultMessage)
    assert result.is_error
    assert result.api_error_status == 400

    requests = [b for b in captured if b.get("tools")]
    assert requests, "no /v1/messages request reached the capture server"
    for body in requests:
        system = body["system"]
        assert len(system) == 3, [s.get("text", "")[:40] for s in system]
        assert system[0]["text"].startswith("x-anthropic-billing-header:")
        assert system[1]["text"] == "You are a Claude agent, built on Anthropic's Claude Agent SDK."
        assert system[2]["text"] == PROMPT
        assert system[2].get("cache_control", {}).get("type") == "ephemeral"

        tools = {t["name"]: t for t in body["tools"]}
        assert sorted(tools) == sorted(f"mcp__strix__{t['name']}" for t in TOOLS)
        assert tools["mcp__strix__exec_command"]["input_schema"] == EXEC_SCHEMA

        # Every text block is either ours, the account reminder, or the environment block.
        unexpected = []
        for message in body["messages"]:
            for text in _text_blocks(message):
                if text == "CAPTURE-USER-TEXT":
                    continue
                if message["role"] == "user" and text.startswith("<system-reminder>"):
                    continue
                if message["role"] == "system" and text.startswith("# Environment"):
                    continue
                unexpected.append((message["role"], text[:60]))
        assert not unexpected, unexpected
        roles = [m["role"] for m in body["messages"]]
        assert roles[0] == "user"
        assert roles[-1] == "system"
        assert body["output_config"] == {"effort": "low"}


async def test_engine_root_cycle_finishes_on_haiku(
    claude_bin: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WP4: a real root agent cycle through ClaudeCodeEngine and the agent loop (≈ $0.001)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    monkeypatch.setenv("STRIX_REASONING_EFFORT", "low")
    report_state = ReportState(run_name="cc-live-engine")
    set_global_report_state(report_state)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    agent = factory.build_strix_agent(
        is_root=True,
        strict_tool_schemas=False,
        chat_completions_tools=True,
        coverage_tools=False,
        proxy_tools=False,
        instructions_override=(
            "You are the root agent of a scan test harness. There is nothing to test. Call "
            "finish_scan exactly once, immediately, with one short sentence in each field."
        ),
        select_tools=lambda *, is_root, skills, tools: [  # noqa: ARG005
            t for t in tools if t.name in {"think", "finish_scan"}
        ],
    )
    sandbox = Mock()
    sandbox.supports_pty.return_value = False
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku", max_budget_usd=1.0, max_turns=5),
        state_dir=tmp_path / ".state",
        binary=claude_bin,
    )
    seen: list[Any] = []
    original = engine_module.AgentWorker.receive_turn

    async def tapped(self: Any) -> Any:
        async for message in original(self):
            seen.append(message)
            yield message

    monkeypatch.setattr(engine_module.AgentWorker, "receive_turn", tapped)
    try:
        result = await asyncio.wait_for(
            run_agent_loop(
                agent=agent,
                initial_input="Begin.",
                run_config=RunConfig(),
                context={
                    "coordinator": coordinator,
                    "sandbox_session": sandbox,
                    "agent_id": "root",
                    "parent_id": None,
                    "interactive": False,
                    ENGINE_KEY: engine,
                },
                max_turns=5,
                coordinator=coordinator,
                agent_id="root",
                interactive=False,
                session=engine.open_session("root", tmp_path / ".state" / "agents.db"),
            ),
            180,
        )
    finally:
        await engine.aclose()
        set_global_report_state(None)

    assert coordinator.statuses["root"] == "completed"
    [init, *_] = [m for m in seen if isinstance(m, SystemInit)]
    assert init.tools
    assert all(tool.startswith("mcp__strix__") for tool in init.tools)
    assistants = [m for m in seen if isinstance(m, AssistantMessage)]
    # finish_scan ended the turn from the PostToolUse hook: one model call, nothing after.
    assert len({m.message_id for m in assistants}) == 1
    last_block = assistants[-1].content[-1]
    assert last_block["type"] == "tool_use"
    assert last_block["name"] == "mcp__strix__finish_scan"
    final = [m for m in seen if isinstance(m, ResultMessage)][-1]
    assert final.stop_reason == "tool_use"
    assert '"scan_completed": true' in result.final_output
    usage = report_state.get_total_llm_usage()
    assert usage["requests"] == 1
    assert usage["cost"] == pytest.approx(final.total_cost_usd)
    assert report_state.run_record["llm"]["resolved_model"] == init.model


async def test_engine_resume_retains_session_context_on_haiku(  # noqa: PLR0915
    claude_bin: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WP5: persist a real Claude Code session, close engine, and --resume it in a new engine."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    monkeypatch.setenv("STRIX_REASONING_EFFORT", "low")
    report_state = ReportState(run_name="cc-live-resume")
    set_global_report_state(report_state)
    try:
        state_dir = tmp_path / ".state"
        agents_db = state_dir / "agents.db"
        registry_path = state_dir / "claude_code.json"
        marker = "ZEBRA-48291"

        class _MinimalAgent:
            def __init__(self) -> None:
                self.name = "Root Agent"
                self.instructions = (
                    "You are a minimal resume-verification assistant. "
                    "Follow instructions concisely."
                )
                self.tools: list[Any] = []
                self.capabilities: list[Any] = []
                self.run_as = None

        agent = _MinimalAgent()
        sandbox = Mock()
        sandbox.supports_pty.return_value = False

        # Phase 1: fresh session stores a marker in Claude Code's transcript, then engine closes.
        engine1 = ClaudeCodeEngine(
            model="claude-code/haiku",
            meter=UsageMeter(model="claude-code/haiku", max_budget_usd=1.0, max_turns=3),
            state_dir=state_dir,
            binary=claude_bin,
        )
        session1 = engine1.open_session("root", agents_db)
        try:
            stream1 = engine1.run_streamed(
                agent,
                input=f"Remember this exact marker: {marker}. Reply with the single word STORED.",
                run_config=RunConfig(),
                context={"agent_id": "root", "sandbox_session": sandbox, ENGINE_KEY: engine1},
                max_turns=2,
                session=session1,
                hooks=None,
            )
            await asyncio.wait_for(_consume_stream(stream1), 120)
        finally:
            await engine1.aclose()
            session1.close()

        reg_after_close = json.loads(registry_path.read_text(encoding="utf-8"))
        assert "root" in reg_after_close
        session_id = reg_after_close["root"]["session_id"]
        assert reg_after_close["root"]["hibernated"] is True
        assert reg_after_close["root"]["persisted"] is True

        # Phase 2: new engine loads claude_code.json, spawns with --resume <session_id>,
        # and asks for the marker without re-sending phase 1's message.
        seen_inits: list[SystemInit] = []
        original = engine_module.AgentWorker.receive_turn

        async def _tapped(self: Any) -> Any:
            async for message in original(self):
                if isinstance(message, SystemInit):
                    seen_inits.append(message)
                yield message

        monkeypatch.setattr(engine_module.AgentWorker, "receive_turn", _tapped)

        engine2 = ClaudeCodeEngine(
            model="claude-code/haiku",
            meter=UsageMeter(model="claude-code/haiku", max_budget_usd=1.0, max_turns=3),
            state_dir=state_dir,
            binary=claude_bin,
        )
        session2 = engine2.open_session("root", agents_db)
        try:
            stream2 = engine2.run_streamed(
                agent,
                input=(
                    "What was the exact marker I asked you to remember? "
                    "Reply with ONLY that marker."
                ),
                run_config=RunConfig(),
                context={"agent_id": "root", "sandbox_session": sandbox, ENGINE_KEY: engine2},
                max_turns=2,
                session=session2,
                hooks=None,
            )
            await asyncio.wait_for(_consume_stream(stream2), 120)
        finally:
            await engine2.aclose()
            session2.close()
    finally:
        set_global_report_state(None)

    assert seen_inits
    assert seen_inits[0].session_id == session_id
    assert marker in str(stream2.final_output or "")


async def test_per_role_models_root_sonnet_subagent_haiku(
    claude_bin: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Root on claude-code/sonnet + subagent on claude-code/haiku: confirm init.model per worker."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    monkeypatch.setenv("STRIX_LLM", "claude-code/sonnet")
    monkeypatch.setenv("STRIX_REASONING_EFFORT", "low")
    monkeypatch.setenv("STRIX_SUBAGENT_LLM", "claude-code/haiku")
    monkeypatch.setenv("STRIX_SUBAGENT_REASONING_EFFORT", "low")

    report_state = ReportState(run_name="cc-live-per-role")
    set_global_report_state(report_state)
    inits_by_agent: dict[str, str] = {}
    original = engine_module.AgentWorker.check_init

    def _tapped_check_init(self: Any, init: SystemInit) -> None:
        original(self, init)
        inits_by_agent[self.agent_id] = init.model

    monkeypatch.setattr(engine_module.AgentWorker, "check_init", _tapped_check_init)

    class _MinimalAgent:
        def __init__(self, name: str) -> None:
            self.name = name
            self.instructions = "Reply with a single word OK."
            self.tools: list[Any] = []
            self.capabilities: list[Any] = []
            self.run_as = None

    sandbox = Mock()
    sandbox.supports_pty.return_value = False
    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    engine = ClaudeCodeEngine(
        model="claude-code/sonnet",
        subagent_model="claude-code/haiku",
        subagent_reasoning_effort="low",
        meter=UsageMeter(model="claude-code/sonnet", max_budget_usd=1.0, max_turns=2),
        state_dir=state_dir,
        binary=claude_bin,
    )
    root_session = engine.open_session("root", agents_db)
    child_session = engine.open_session("child1", agents_db)
    try:
        root_stream = engine.run_streamed(
            _MinimalAgent("Root Agent"),
            input="Reply with OK.",
            run_config=RunConfig(),
            context={
                "agent_id": "root",
                "parent_id": None,
                "sandbox_session": sandbox,
                ENGINE_KEY: engine,
            },
            max_turns=2,
            session=root_session,
            hooks=None,
        )
        await asyncio.wait_for(_consume_stream(root_stream), 120)

        child_stream = engine.run_streamed(
            _MinimalAgent("Sub Agent"),
            input="Reply with OK.",
            run_config=RunConfig(),
            context={
                "agent_id": "child1",
                "parent_id": "root",
                "sandbox_session": sandbox,
                ENGINE_KEY: engine,
            },
            max_turns=2,
            session=child_session,
            hooks=None,
        )
        await asyncio.wait_for(_consume_stream(child_stream), 120)
    finally:
        await engine.aclose()
        root_session.close()
        child_session.close()
        set_global_report_state(None)

    assert inits_by_agent["root"].startswith("claude-sonnet-")
    assert inits_by_agent["child1"].startswith("claude-haiku-")
    llm = report_state.run_record["llm"]
    assert llm["resolved_model"] == inits_by_agent["root"]
    assert llm["subagent_resolved_model"] == inits_by_agent["child1"]
    assert llm["claude_code"]["agent_models"] == {
        "root": inits_by_agent["root"],
        "child1": inits_by_agent["child1"],
    }


async def _consume_stream(stream: Any) -> list[Any]:
    return [ev async for ev in stream.stream_events()]
