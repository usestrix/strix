"""Strix tool: connect to and audit MCP servers for tool poisoning, rug-pulls
and indirect prompt injection.

Thin wrapper over `mcp_core` (which holds all the testable logic). `mcp_connect`
opens one real connection and keeps it open for the life of the session_id, reused
by every later action on that id (`mcp_enumerate`, `mcp_invoke`, `mcp_audit`,
`mcp_read_resource`, `mcp_diff`) until `mcp_disconnect` closes it. A fresh
reconnect per action was tried first and dropped: over stdio every new connection
is a new server process, which loses state the server keeps per session -- exactly
what `sustained`/rug-pull detection needs to see change.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import uuid
from dataclasses import dataclass, field
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.core.action_approvals import check_action, guard_function_tool
from strix.tools.mcp_client import mcp_core


@dataclass
class _Session:
    client: Any  # open mcp.ClientSession; only ever called, never entered/exited, off-task
    target: Any  # original target descriptor (for logging/reports only; never reconnected)
    owner_task: asyncio.Task[None]  # see _session_owner
    close_event: asyncio.Event
    snapshot: list[mcp_core.ToolDef] = field(default_factory=list)


_sessions: dict[str, _Session] = {}


async def _session_owner(
    target: Any, ready: asyncio.Future[Any], close_event: asyncio.Event
) -> None:
    """Every SDK tool call can run in its own asyncio Task, but an anyio cancel scope
    can only be exited in the task that entered it -- so `target`'s connection is
    opened and closed here, in ONE dedicated task that outlives any single tool call,
    never entered/exited from whichever task later calls `mcp_invoke`/`mcp_disconnect`.
    Those only ever call methods on the already-open `client` (plain request/response,
    not a context manager), which is safe from any task."""
    try:
        async with mcp_core._session(target) as client:
            if not ready.done():
                ready.set_result(client)
            await close_event.wait()
    except Exception as e:  # noqa: BLE001 - surface a connect failure to whoever is waiting
        if not ready.done():
            ready.set_exception(e)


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
    if transport == "sse":
        if not url:
            raise ValueError("sse transport requires `url`")
        return ("sse", url)
    if transport in ("http", "streamable-http"):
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


def _exec_approval_args(target: Any) -> dict[str, Any] | None:
    """What `check_action` sees for a stdio connect: the real command, same shape
    `exec_command` is judged on, since starting an arbitrary local process is the
    same category of action regardless of which tool asked for it. None for any
    other transport (nothing runs locally)."""
    import mcp

    if isinstance(target, mcp.StdioServerParameters):
        return {"cmd": " ".join([target.command, *target.args])}
    return None


def _make_approve(ctx: RunContextWrapper, session_id: str) -> mcp_core.Approve:
    """An `approve` hook for `mcp_core`'s automatic sweeps (the audit itself choosing
    which tool to call next, with sampled arguments) -- NOT for `mcp_invoke`, which an
    agent calls by name and which is already gated directly via `@guard_function_tool`
    below. Routes through the same `check_action`/`ACTION_APPROVAL_TOOLS` judge as
    `call_mcp`, so a sampled argument that happens to be destructive (e.g. a `sql`
    parameter defaulted to something that deletes rows) is checked before it runs,
    not just a tool whose NAME looks risky."""

    async def approve(target_tool: str, arguments: dict[str, Any]) -> str | None:
        return await check_action(
            ctx,
            "mcp_invoke",
            {"session_id": session_id, "target_tool": target_tool, "arguments": arguments},
        )

    return approve


HOST_STDIO_ENV = "STRIX_MCP_ALLOW_HOST_STDIO"


async def _open_session(ctx: RunContextWrapper, target: Any) -> tuple[str, Any]:
    """Open `target` and keep the connection alive under a new session id.

    For a stdio target this starts the server's command as a child process. It runs
    on this host, not inside a scan sandbox -- MCP's stdio transport needs a live
    bidirectional pipe to the child's stdin/stdout, which the sandbox's exec API
    does not expose. Routing it through `check_action` (the same gate `exec_command`
    uses) at least puts a human/judge between an arbitrary command and it actually
    running; it does not isolate the process once approved. Because of that, stdio
    targets are refused unless `STRIX_MCP_ALLOW_HOST_STDIO=1` is set -- only do so
    when Strix itself runs inside a sandbox/VM (so this inherits that isolation) or
    the server is one you already trust enough to run locally.
    """
    connect_args = _exec_approval_args(target)
    if connect_args is not None:
        # Off by default: an untrusted server's command must not start on the host
        # just because an approval was clicked. Operators who are running Strix
        # itself inside a sandbox/VM (or auditing their own server) opt in explicitly.
        if os.environ.get(HOST_STDIO_ENV, "").strip().lower() not in {"1", "true", "yes"}:
            raise PermissionError(
                "stdio MCP targets start the server's command as a process on this host, "
                "not in the scan sandbox, so they are disabled by default. Use an http/sse "
                f"target, or set {HOST_STDIO_ENV}=1 if Strix itself runs in a sandbox/VM "
                "and you trust this server enough to run it."
            )
        blocked = await check_action(ctx, "exec_command", connect_args)
        if blocked is not None:
            raise PermissionError(blocked)
    ready: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
    close_event = asyncio.Event()
    owner_task = asyncio.create_task(_session_owner(target, ready, close_event))
    try:
        client = await ready
    except Exception:
        with contextlib.suppress(Exception):
            await owner_task
        raise
    sid = f"mcp_{uuid.uuid4().hex[:8]}"
    _sessions[sid] = _Session(
        client=client, target=target, owner_task=owner_task, close_event=close_event
    )
    return sid, client


@function_tool(timeout=120, strict_mode=False)
async def mcp_connect(
    ctx: RunContextWrapper,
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
    every resource, and checks for rug-pulls. The connection stays open under the
    returned `session_id` for later actions on this same server session.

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
        sid, client = await _open_session(ctx, target)
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}", "session_id": None}
    try:
        result = (
            await mcp_core.audit_server(client, approve=_make_approve(ctx, sid))
            if audit
            else await mcp_core.enumerate_server(client)
        )
        _sessions[sid].snapshot = result["tools"]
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
        # The connection itself succeeded and stays open under sid: mcp_enumerate /
        # mcp_invoke / mcp_disconnect can still use it even though the audit crashed.
        return {
            "success": False,
            "error": f"{type(e).__name__}: {e}",
            "session_id": sid,
        }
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
        result = await mcp_core.enumerate_server(sess.client)
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@guard_function_tool
@function_tool(timeout=60, strict_mode=False)
async def mcp_invoke(
    ctx: RunContextWrapper,
    session_id: str,
    target_tool: str,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Invoke a tool on a connected MCP server and scan its OUTPUT for indirect
    prompt injection (text that looks aimed at the model, not the user).

    This goes through the same action-approval check as `call_mcp`: a call judged
    destructive, state-changing, or disruptive may be blocked or held for a human
    to approve, depending on how the scan is configured.

    Args:
        session_id: A session id returned by `mcp_connect`.
        target_tool: The exact tool name, as returned by `mcp_connect`/`mcp_enumerate`.
        arguments: Arguments for the tool call.
    """
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = await mcp_core.invoke_tool(sess.client, target_tool, arguments)
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@function_tool(timeout=300)
async def mcp_audit(
    ctx: RunContextWrapper,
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
            sess.client,
            allow_risky=bool(allow_risky),
            active=active,
            sustained=bool(sustained),
            approve=_make_approve(ctx, session_id),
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
        result = await mcp_core.read_resource(sess.client, uri)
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
        current = await mcp_core.enumerate_server(sess.client)
        changes = mcp_core.detect_rug_pull(sess.snapshot, current["tools"])
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return {"success": True, "rug_pull_detected": bool(changes), "changes": changes}


@function_tool(timeout=10)
async def mcp_disconnect(session_id: str) -> dict[str, Any]:
    """Close an MCP session and its live connection.

    Args:
        session_id: A session id returned by `mcp_connect`.
    """
    sess = _sessions.pop(session_id, None)
    if sess is None:
        return {"success": False}
    sess.close_event.set()
    try:
        await asyncio.wait_for(sess.owner_task, timeout=10)
    except Exception as e:  # noqa: BLE001 - closing a dead connection must not raise to the agent
        return {"success": True, "close_error": f"{type(e).__name__}: {e}"}
    else:
        return {"success": True}
