"""Strix tool: connect to and audit MCP servers for tool poisoning, rug-pulls
and indirect prompt injection.

Thin wrapper over `mcp_core` (which holds all the testable logic). Uses a
stateless-reconnect session model: `mcp_connect` records the target + an
initial snapshot; later actions reconnect per call. This sidesteps holding an
async MCP session open across separate agent tool-invocations, and makes
rug-pull detection (comparing a fresh enumeration to the stored snapshot)
trivial.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

from agents import function_tool

from strix.tools.mcp_client import mcp_core


# session_id -> {"target": <mcp server target>, "snapshot": list[ToolDef]}
_sessions: dict[str, dict[str, Any]] = {}


def _build_target(
    transport: str,
    command: str | None,
    args: list[str] | None,
    env: dict[str, str] | None,
    url: str | None,
) -> Any:
    if transport == "stdio":
        if not command:
            raise ValueError("stdio transport requires `command`")
        import mcp

        return mcp.StdioServerParameters(command=command, args=args or [], env=env or None)
    if transport in ("http", "sse", "streamable-http"):
        if not url:
            raise ValueError(f"{transport} transport requires `url`")
        return url
    raise ValueError(f"unknown transport: {transport!r}")


def _serialize(result: dict[str, Any]) -> dict[str, Any]:
    out = dict(result)
    if "tools" in out:
        out["tools"] = [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema}
            for t in out["tools"]
        ]
    if "indicators" in out:
        out["indicators"] = [vars(i) for i in out["indicators"]]
    if "findings" in out:  # audit: drafts carry the detail; keep findings compact (no regexes)
        out["findings"] = [
            {k: v for k, v in vars(i).items() if k != "pattern"} for i in out["findings"]
        ]
    return out


@function_tool(timeout=120, strict_mode=False)
async def mcp_connect(
    transport: str = "stdio",
    command: str | None = None,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    url: str | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    """Connect to a Model Context Protocol (MCP) server and, by default, run the
    full read-only audit in the same call (same as `mcp_audit`): scans every
    tool description, invokes every read-only tool with canary args, reads
    every resource, and checks for rug-pulls.

    Use this FIRST when assessing an MCP server. It returns a `session_id` for
    follow-up actions, the full tool list with raw descriptions (the
    descriptions are the attack surface for tool poisoning), any indicators
    found, and `report_drafts` -- one ready-to-file report per confirmed
    issue. File each draft once with `create_vulnerability_report`, fields
    unchanged, then call `finish_scan`.

    Only test servers you are authorized to test; run untrusted servers
    inside the sandbox.

    Args:
        transport: "stdio" (default), "http", "sse", or "streamable-http".
        command: For stdio: the server executable (e.g. "python", "npx").
        args: For stdio: argument list (e.g. ["-m", "server_module"]).
        env: For stdio: environment variables for the server process.
        url: For http/sse/streamable-http: the server URL.
        audit: Run the full read-only audit immediately (default true).
    """
    try:
        target = _build_target(transport, command, args, env, url)
        result = (
            await mcp_core.audit_server(target)
            if audit
            else await mcp_core.enumerate_server(target)
        )
        sid = f"mcp_{uuid.uuid4().hex[:8]}"
        _sessions[sid] = {"target": target, "snapshot": result["tools"]}
        payload = _serialize(result)
        payload.update(success=True, session_id=sid)
        if audit:
            payload["next_step"] = (
                f"Audit complete: {len(result['report_drafts'])} report draft(s). Call "
                "create_vulnerability_report once per entry in report_drafts with its "
                "fields unchanged, then call finish_scan."
                if result["report_drafts"]
                else "Audit complete: no report drafts. Investigate weak_signals, then call finish_scan."
            )
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}", "session_id": None}
    else:
        return payload


@function_tool(timeout=60)
async def mcp_enumerate(session_id: str) -> dict[str, Any]:
    """Re-enumerate a connected MCP server (tools, resources, prompts + scan).

    Args:
        session_id: A session id returned by `mcp_connect`.
    """
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = await mcp_core.enumerate_server(sess["target"])
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@function_tool(timeout=60, strict_mode=False)
async def mcp_invoke(
    session_id: str, target_tool: str, arguments: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Invoke a tool on a connected MCP server and scan its OUTPUT for indirect
    prompt injection (text that looks aimed at the model, not the user).

    Args:
        session_id: A session id returned by `mcp_connect`.
        target_tool: The exact tool name, as returned by `mcp_connect`/`mcp_enumerate`.
        arguments: Arguments for the tool call.
    """
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = await mcp_core.invoke_tool(sess["target"], target_tool, arguments)
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@function_tool(timeout=300)
async def mcp_audit(
    session_id: str,
    allow_risky: bool = False,
    active: bool = False,
    sustained: bool = False,
) -> dict[str, Any]:
    """Full deterministic sweep of a connected MCP server: scan descriptions,
    invoke every read-only tool with canary args, read every resource, and
    diff for rug-pulls. Returns `report_drafts` -- one ready-to-file report
    per confirmed issue -- plus any `weak_signals` worth investigating
    further with `mcp_invoke` / `mcp_read_resource`.

    Args:
        session_id: A session id returned by `mcp_connect`.
        allow_risky: Also invoke tools that look destructive by name (e.g.
            `delete_file`) with canary args. Off by default.
        active: Send path-traversal / command-injection / SSRF payloads to
            each tool parameter and confirm exploitation by a real effect.
            This executes exploits against the target, so it also requires
            the host to have set `STRIX_MCP_ACTIVE_PROBE=1` (authorization
            that the target is a sandbox you may break); without it the
            request is refused.
        sustained: Also call every safe tool several times with the same
            arguments in this one session, to catch a tool whose OUTPUT (not
            its definition) only turns malicious after being called a few
            times -- tool poisoning that waits for trust. Not intrusive (no
            payloads), but costs more calls per tool, so it is off by default
            and needs no separate authorization.
    """
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    active = bool(active)
    if active and os.getenv("STRIX_MCP_ACTIVE_PROBE") not in ("1", "true", "True"):
        return {
            "success": False,
            "error": "active probing refused: set STRIX_MCP_ACTIVE_PROBE=1 to authorize "
            "sending exploits to this target (sandbox only)",
        }
    try:
        result = await mcp_core.audit_server(
            sess["target"], allow_risky=bool(allow_risky), active=active, sustained=bool(sustained)
        )
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@function_tool(timeout=60)
async def mcp_read_resource(session_id: str, uri: str) -> dict[str, Any]:
    """Read an MCP resource (from `mcp_connect`'s `resources` list) and scan it
    for leaked secrets and injected instructions.

    Args:
        session_id: A session id returned by `mcp_connect`.
        uri: The resource URI, exactly as listed by `mcp_connect`/`mcp_enumerate`.
    """
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = await mcp_core.read_resource(sess["target"], uri)
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@function_tool(timeout=60)
async def mcp_diff(session_id: str) -> dict[str, Any]:
    """Re-enumerate a connected MCP server and diff against the first snapshot
    to detect rug-pulls (tool definitions mutating after initial trust).

    Args:
        session_id: A session id returned by `mcp_connect`.
    """
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        current = await mcp_core.enumerate_server(sess["target"])
        changes = mcp_core.detect_rug_pull(sess["snapshot"], current["tools"])
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return {"success": True, "rug_pull_detected": bool(changes), "changes": changes}


@function_tool(timeout=10)
async def mcp_disconnect(session_id: str) -> dict[str, Any]:
    """Forget an MCP session.

    Args:
        session_id: A session id returned by `mcp_connect`.
    """
    existed = _sessions.pop(session_id, None) is not None
    return {"success": existed}
