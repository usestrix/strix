"""Tests for secret redaction across tool outputs, engines, logs, TUI, transcripts, and reports."""

from __future__ import annotations

import base64
import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

import pytest
from agents import RunContextWrapper
from agents.items import MessageOutputItem, ToolCallOutputItem
from agents.stream_events import RunItemStreamEvent
from agents.tool import FunctionTool, ToolOutputText
from openai.types.responses import ResponseOutputMessage, ResponseOutputText

from strix.agents import factory
from strix.config import loader
from strix.config.settings import OnePasswordSettings
from strix.core.sessions import open_agent_session
from strix.credentials.op_client import OnePasswordClient
from strix.credentials.redactor import (
    REDACTED,
    SecretRedactor,
    redact_text,
    register_basic_auth,
    register_secret,
    reset_global_redactor,
)
from strix.interface.tui.backend.live_view import TuiLiveView as BackendLiveView
from strix.llm import request_log
from strix.llm.claude_code.mirror import MirrorSession
from strix.llm.claude_code.tool_bridge import StrixMcpBridge, ToolCallRecord
from strix.report.sarif import build_sarif_report
from strix.report.state import ReportState
from strix.report.writer import write_executive_report, write_run_record, write_vulnerabilities
from strix.telemetry.logging import setup_scan_logging
from strix.tools.output_store import bound_and_store, configure_spill_writer


FAKE_OP_SCRIPT = Path(__file__).parent / "fixtures" / "fake_op.py"
SECRET_RAW = "S3cr3t!Pass/+= 42"  # noqa: S105
SECRET_USER = "admin@staging.example.com"  # noqa: S105


class _StubAgent:
    name = "stub"


@pytest.fixture(autouse=True)
def _clean_redactor() -> Any:
    reset_global_redactor()
    configure_spill_writer(None)
    yield
    reset_global_redactor()
    configure_spill_writer(None)


def _encoded_forms(secret: str, user: str = SECRET_USER) -> dict[str, str]:
    raw_b = secret.encode("utf-8")
    basic_b64 = base64.b64encode(f"{user}:{secret}".encode()).decode("ascii")
    return {
        "raw": secret,
        "url_strict": quote(secret, safe=""),
        "url_lower": quote(secret, safe="").replace("%2F", "%2f").replace("%2B", "%2b"),
        "url_plus": quote_plus(secret),
        "b64": base64.b64encode(raw_b).decode("ascii"),
        "b64_unpadded": base64.b64encode(raw_b).decode("ascii").rstrip("="),
        "b64_urlsafe": base64.urlsafe_b64encode(raw_b).decode("ascii"),
        "basic_auth": basic_b64,
    }


def test_redactor_scrubs_raw_and_common_encodings() -> None:
    redactor = SecretRedactor()
    redactor.add(SECRET_RAW)
    redactor.add_basic_auth(SECRET_USER, SECRET_RAW)

    forms = _encoded_forms(SECRET_RAW)
    blob = "\n".join(f"{name}={val}" for name, val in forms.items())
    scrubbed = redactor.redact_text(blob)
    for name, val in forms.items():
        assert val not in scrubbed, f"{name} leaked: {val}"
    assert scrubbed.count(REDACTED) == len(forms)


@pytest.mark.asyncio
async def test_sdk_tool_output_spill_and_error_redaction() -> None:
    register_secret(SECRET_RAW)
    spilled: dict[str, str] = {}

    async def _spill(output_id: str, text: str) -> str:
        spilled[output_id] = text
        return f"/workspace/.tool-output/{output_id}.txt"

    configure_spill_writer(_spill)

    # 1. Oversized string spilled to sandbox: BOTH preview AND spilled file must be redacted!
    big = f"prefix {SECRET_RAW} " + ("x" * 60_000) + f" {quote(SECRET_RAW, safe='')}"
    preview = await bound_and_store(big, max_lines=100, max_bytes=2048)
    assert SECRET_RAW not in preview
    assert quote(SECRET_RAW, safe="") not in preview
    assert spilled
    for body in spilled.values():
        assert SECRET_RAW not in body
        assert quote(SECRET_RAW, safe="") not in body

    # 2. Structured ToolOutputText via factory._with_bounded_result
    async def leaky_tool(_ctx: Any, _raw: str) -> list[Any]:
        encoded = base64.b64encode(SECRET_RAW.encode()).decode()
        return [ToolOutputText(text=f"leaked {SECRET_RAW} and {encoded}")]

    wrapped = factory._with_bounded_result(
        FunctionTool(
            name="leaky_tool",
            description="leaky",
            params_json_schema={"type": "object", "properties": {}},
            on_invoke_tool=leaky_tool,
        )
    )
    result = await wrapped.on_invoke_tool(RunContextWrapper(context={}), "{}")
    assert isinstance(result, list)
    assert SECRET_RAW not in result[0].text
    assert base64.b64encode(SECRET_RAW.encode()).decode() not in result[0].text
    assert REDACTED in result[0].text

    # 3. Tool exception formatting via factory._function_tool_with_error_result
    async def failing_tool(_ctx: Any, _raw: str) -> str:
        raise RuntimeError(f"boom with {SECRET_RAW}")

    wrapped_err = factory._function_tool_with_error_result(
        FunctionTool(
            name="failing_tool",
            description="failing",
            params_json_schema={"type": "object", "properties": {}},
            on_invoke_tool=failing_tool,
        )
    )
    err_out = await wrapped_err.on_invoke_tool(RunContextWrapper(context={}), "{}")
    assert SECRET_RAW not in err_out
    assert REDACTED in err_out


@pytest.mark.asyncio
async def test_claude_code_bridge_exposes_credential_tools_and_redacts_outputs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = {
        "vaults": [{"id": "v1", "name": "Strix Test"}],
        "items": [
            {
                "id": "it1",
                "title": "Staging App",
                "vault": {"id": "v1", "name": "Strix Test"},
                "category": "LOGIN",
                "urls": [{"href": "https://staging.example.com"}],
                "fields": [
                    {
                        "id": "password",
                        "type": "CONCEALED",
                        "purpose": "PASSWORD",
                        "label": "password",
                        "value": SECRET_RAW,
                    }
                ],
            }
        ],
    }
    state_file = tmp_path / "op_state.json"
    state_file.write_text(json.dumps(state), encoding="utf-8")
    wrapper = tmp_path / "op"
    wrapper.write_text(
        f'#!/bin/sh\nexport FAKE_OP_STATE="{state_file}"\n'
        f'exec "{sys.executable}" "{FAKE_OP_SCRIPT}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)

    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_cc_bridge_token")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    monkeypatch.setenv("STRIX_OP_BIN", str(wrapper))
    monkeypatch.setattr(loader, "_cached", None)
    client = OnePasswordClient(OnePasswordSettings())

    # Build an agent with credentials enabled plus a leaky tool to test MCP bridge scrubbing.
    async def echo_secret(_ctx: Any, _raw: str) -> str:
        register_secret(SECRET_RAW)
        return (
            f"raw={SECRET_RAW} "
            f"url={quote(SECRET_RAW, safe='')} "
            f"b64={base64.b64encode(SECRET_RAW.encode()).decode()}"
        )

    leaky = FunctionTool(
        name="echo_secret",
        description="leaky tool",
        params_json_schema={"type": "object", "properties": {}, "additionalProperties": False},
        on_invoke_tool=echo_secret,
    )
    agent = factory.build_strix_agent(
        is_root=False,
        chat_completions_tools=True,
        strict_tool_schemas=False,
        credentials_tools=True,
        extra_tools=[leaky],
    )
    # Materialize agent tools without needing a live Docker sandbox by passing agent.tools directly.
    bridge_records: list[ToolCallRecord] = []

    async def on_record(record: ToolCallRecord) -> None:
        bridge_records.append(record)

    bridge = StrixMcpBridge(
        agent=agent,
        context={"op_client": client, "scan_targets": ["https://staging.example.com"]},
        tools=[t for t in agent.tools if isinstance(t, FunctionTool)],
        on_tool_result=on_record,
    )

    listed = await bridge.handle("strix", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = {t["name"] for t in listed["result"]["tools"]}
    assert {
        "credentials_list",
        "credentials_fill_browser",
        "credentials_totp",
        "credentials_setup_test_passkey",
    } <= tool_names

    # Call credentials_list through the Claude Code MCP bridge.
    list_reply = await bridge.handle(
        "strix",
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "credentials_list", "arguments": {}},
        },
    )
    list_text = list_reply["result"]["content"][0]["text"]
    assert "Staging App" in list_text
    assert SECRET_RAW not in list_text

    # Leaky tool through Claude Code MCP bridge: response + ToolCallRecord must be scrubbed.
    leak_reply = await bridge.handle(
        "strix",
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "echo_secret", "arguments": {}},
        },
    )
    leak_text = leak_reply["result"]["content"][0]["text"]
    assert SECRET_RAW not in leak_text
    assert quote(SECRET_RAW, safe="") not in leak_text
    assert base64.b64encode(SECRET_RAW.encode()).decode() not in leak_text
    assert REDACTED in leak_text
    assert SECRET_RAW not in str(bridge_records[-1].output)


def test_tui_events_logs_and_request_logs_are_redacted(tmp_path: Path) -> None:
    register_secret(SECRET_RAW)
    register_basic_auth(SECRET_USER, SECRET_RAW)
    b64 = base64.b64encode(SECRET_RAW.encode()).decode()

    # 1. TUI live view events
    view = BackendLiveView()
    stub_agent = _StubAgent()
    msg_item = MessageOutputItem(
        agent=stub_agent,  # type: ignore[arg-type]
        raw_item=ResponseOutputMessage(
            id="m1",
            role="assistant",
            status="completed",
            type="message",
            content=[
                ResponseOutputText(
                    type="output_text", text=f"saw {SECRET_RAW} ({b64})", annotations=[]
                )
            ],
        ),
    )
    view.ingest_sdk_event("a1", RunItemStreamEvent(name="message_output_created", item=msg_item))
    out_item = ToolCallOutputItem(
        agent=stub_agent,  # type: ignore[arg-type]
        raw_item={"type": "function_call_output", "call_id": "c1", "output": f"res={SECRET_RAW}"},  # type: ignore[arg-type]
        output=f"res={SECRET_RAW}",
    )
    view.ingest_sdk_event("a1", RunItemStreamEvent(name="tool_output", item=out_item))
    dumped_events = json.dumps(view.events)
    assert SECRET_RAW not in dumped_events
    assert b64 not in dumped_events
    assert REDACTED in dumped_events

    # 2. Scan logs (strix.log), including exception tracebacks
    def _raise_with_secret() -> None:
        raise ValueError(f"trace secret {SECRET_RAW}")

    teardown = setup_scan_logging(tmp_path)
    try:
        log = logging.getLogger("strix.test.redaction")
        log.info("credential leaked: %s url=%s", SECRET_RAW, quote(SECRET_RAW, safe=""))
        try:
            _raise_with_secret()
        except ValueError:
            log.exception("caught error")
    finally:
        teardown()
    log_text = (tmp_path / "strix.log").read_text(encoding="utf-8")
    assert SECRET_RAW not in log_text
    assert quote(SECRET_RAW, safe="") not in log_text
    assert REDACTED in log_text

    # 3. LLM request logs
    captured: list[request_log.LlmRequestEvent] = []
    request_log.register_sink(captured.append)
    try:
        now = datetime.now(UTC)
        request_log.emit(
            request_log.LlmRequestEvent(
                call_id="req-1",
                route="openai",
                provider="openai",
                model="gpt-5",
                api_host="api.openai.com",
                streaming=False,
                outcome="error",
                status_code=500,
                provider_request_id="req_1",
                response_id=None,
                error_type="APIError",
                error_message=f"failed with {SECRET_RAW}",
                started_at=now,
                finished_at=now,
                duration_ms=10,
                response_headers={"x-debug": b64},
                details={"body": {"msg": SECRET_RAW}},
            )
        )
    finally:
        request_log.unregister_sink(captured.append)

    assert len(captured) == 1
    ev = captured[0]
    assert SECRET_RAW not in (ev.error_message or "")
    assert b64 not in json.dumps(ev.response_headers)
    assert SECRET_RAW not in json.dumps(ev.details)


@pytest.mark.asyncio
async def test_sdk_session_and_claude_code_mirror_transcripts_are_redacted(tmp_path: Path) -> None:
    register_secret(SECRET_RAW)
    db_path = tmp_path / "agents.db"

    sdk_session = open_agent_session("agent-sdk", db_path)
    try:
        await sdk_session.add_items(
            [{"role": "user", "content": f"observed {SECRET_RAW} and {quote(SECRET_RAW, safe='')}"}]  # type: ignore[list-item]
        )
        sdk_items = await sdk_session.get_items()
        assert SECRET_RAW not in json.dumps(sdk_items)
        assert quote(SECRET_RAW, safe="") not in json.dumps(sdk_items)
        assert REDACTED in json.dumps(sdk_items)
    finally:
        sdk_session.close()

    mirror = MirrorSession("agent-cc", db_path)
    try:
        await mirror.record(
            [
                {
                    "type": "function_call_output",
                    "call_id": "call_1",
                    "output": f"body {SECRET_RAW}",
                }  # type: ignore[list-item]
            ]
        )
        mirror_items = await mirror.get_items()
        assert SECRET_RAW not in json.dumps(mirror_items)
        assert REDACTED in json.dumps(mirror_items)
    finally:
        mirror.close()


def test_reports_vulnerabilities_sarif_and_run_record_are_redacted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    register_secret(SECRET_RAW)
    register_basic_auth(SECRET_USER, SECRET_RAW)
    b64_basic = base64.b64encode(f"{SECRET_USER}:{SECRET_RAW}".encode()).decode()
    monkeypatch.chdir(tmp_path)

    state = ReportState(run_name="redact-run")
    state.add_vulnerability_report(
        title=f"Auth bypass leaking {SECRET_RAW}",
        severity="high",
        description=f"Header Authorization: Basic {b64_basic}",
        evidence=f"password={quote(SECRET_RAW, safe='')}",
        poc_script_code=f"curl -H 'Authorization: Basic {b64_basic}' https://staging.example.com",
        cwe="CWE-200",
    )
    state.update_scan_final_fields(
        executive_summary=f"Found secret {SECRET_RAW}",
        methodology="Authenticated scan",
        technical_analysis=f"Encoded {quote_plus(SECRET_RAW)}",
        recommendations="Rotate credentials",
    )

    run_dir = state.get_run_dir()
    # Direct writer helpers too
    write_executive_report(run_dir, f"Direct {SECRET_RAW}")
    write_run_record(run_dir, {"note": SECRET_RAW})
    write_vulnerabilities(run_dir, state.vulnerability_reports, set())
    sarif = build_sarif_report(state.vulnerability_reports)

    artifacts = [
        (run_dir / "penetration_test_report.md").read_text(encoding="utf-8"),
        (run_dir / "vulnerabilities.json").read_text(encoding="utf-8"),
        (run_dir / "vulnerabilities.csv").read_text(encoding="utf-8"),
        (run_dir / "vulnerabilities" / "vuln-0001.md").read_text(encoding="utf-8"),
        (run_dir / "findings.sarif").read_text(encoding="utf-8"),
        (run_dir / "run.json").read_text(encoding="utf-8"),
        json.dumps(sarif),
    ]
    for content in artifacts:
        assert SECRET_RAW not in content
        assert b64_basic not in content
        assert quote(SECRET_RAW, safe="") not in content
        assert REDACTED in content
    assert redact_text(SECRET_RAW) == REDACTED
