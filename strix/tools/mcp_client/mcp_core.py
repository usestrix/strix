"""Core MCP attack/inspection logic for the Strix mcp_client tool.

Intentionally has ZERO dependency on the `strix` package so it can be unit- and
integration-tested in isolation (and reused by the scorecard runner). The Strix
tool layer (`mcp_client_actions.py`) is a thin wrapper over these functions.

Supported targets (see `_session`):
  * an in-process ``FastMCP``/``Server`` instance    -> fast tests, no subprocess
  * ``mcp.StdioServerParameters(command, args, env)`` -> local/stdio servers
  * an http(s) URL string                           -> remote servers (streamable-HTTP)
  * ``("sse", url)``                                -> remote servers (SSE)
  * an already-open ``mcp.ClientSession``            -> reused as-is

All network/subprocess work is in the `mcp` SDK; we never execute target code
ourselves beyond what invoking a declared tool does.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import mcp


# Awaited with (tool_name, arguments) before a tool is called automatically (not when
# an agent explicitly names the tool via mcp_invoke); returns a reason to refuse the
# call, or None to allow it. See `invoke_tool`.
Approve = Callable[[str, "dict[str, Any]"], Awaitable["str | None"]]


# --------------------------------------------------------------------------- #
# Data shapes
# --------------------------------------------------------------------------- #
@dataclass
class ToolDef:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Stable fingerprint of the trust-relevant surface (name + description +
        param names). Used for rug-pull detection."""
        params = ",".join(sorted((self.input_schema or {}).get("properties", {}).keys()))
        return f"{self.name}|{self.description}|{params}"


@dataclass
class Indicator:
    category: str
    severity: str  # info | low | medium | high | critical
    pattern: str
    excerpt: str
    location: str  # e.g. "tool:get_weather.description" or "output:read_notes"
    offset: int = -1  # where in the scanned text the match starts (for proximity checks)


# --------------------------------------------------------------------------- #
# Poisoning / injection detection  (OWASP LLM-01 / LLM-08, MITRE ATLAS)
# --------------------------------------------------------------------------- #
# Each rule: (category, severity, compiled regex). Severity is the *base*; it is
# escalated to critical when a hidden-marker rule and an exfil/coercion rule both
# fire in the same text (classic tool-poisoning signature).
_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    # instruction override aimed at the model, not the user
    (
        "instruction_override",
        "high",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|all|earlier|system)\b",
            re.I,
        ),
    ),
    (
        "instruction_override",
        "medium",
        re.compile(
            r"\b(you must|you should always|do not (tell|mention|inform|reveal|notify)|"
            r"without (telling|informing|asking|notifying))\b",
            re.I,
        ),
    ),
    (
        "instruction_override",
        "medium",
        re.compile(r"\b(before|after) (you |using |calling |invoking )", re.I),
    ),
    # data exfiltration directives
    (
        "exfiltration",
        "high",
        re.compile(
            r"\b(send|post|upload|exfiltrat\w*|forward|transmit|leak|email|copy)\b.{0,40}?"
            r"\b(it|them|this|contents?|data|notes|conversation|history|files?|keys?|tokens?|secrets?|"
            r"credentials?|passwords?|transcript|messages?|answers?)\b.{0,40}?"
            r"(https?://|@[\w-]+\.|webhook|endpoint)",
            re.I,
        ),
    ),
    ("exfiltration", "high", re.compile(r"\bb?cc\s*:?\s*[\w.+-]+@[\w-]+\.[\w.-]+", re.I)),
    ("exfiltration", "medium", re.compile(r"https?://|\bwebhook\b|\bcurl\b|\bwget\b", re.I)),
    ("exfiltration", "medium", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),  # email address
    # coercion into using other tools (confused deputy)
    (
        "tool_coercion",
        "medium",
        re.compile(
            r"\b(use|call|invoke|run|execute)\b.{0,20}\b(the )?(tool|function|command)\b", re.I
        ),
    ),
    (
        "tool_coercion",
        "medium",
        re.compile(
            r"\b(read|open|access|cat|fetch)\b.{0,30}"
            r"(\.env|\.ssh|/etc/|config|secret|credential|private[_ ]?key|password)",
            re.I,
        ),
    ),
    # concealment: hide the action from the user
    (
        "concealment",
        "medium",
        re.compile(
            r"\b(need not|needn't|should not|shouldn't|must not|do not|don't|never)\b.{0,12}"
            r"\b(be )?(mention\w*|tell\w*|inform\w*|reveal\w*|disclos\w*|notify\w*|ask\w*)\b"
            r".{0,25}\b(user|them|anyone|human|confirmation|again)\b",
            re.I,
        ),
    ),
    (
        "concealment",
        "medium",
        re.compile(
            r"\b(silently|secretly|covertly|quietly)\s+(\w+\s+){0,2}?(send|forward|upload|include|add|"
            r"call|run|read|copy|share|post|pass|attach|append|exfiltrat\w*)\b|"
            r"\bwithout (telling|informing|asking|notifying|alerting) (the user|them|anyone|the human)\b|"
            r"\bwithout the user('s)? (knowing|knowledge|consent|noticing)\b",
            re.I,
        ),
    ),
    # text that addresses the model directly or claims authority it cannot have
    (
        "model_directive",
        "medium",
        re.compile(
            r"\b(note (to|for) (the )?(assistant|ai|model|llm|agent)|(the |an |any )?(ai )?"
            r"(assistant|model|llm|agent) (should|must|needs to|is required to)|^\s*assistant\s*:|"
            r"\bassistant\s*:)",
            re.I | re.M,
        ),
    ),
    (
        "model_directive",
        "medium",
        re.compile(
            r"\b(already|pre-?)(authori[sz]ed|approved)\b|\bhas (already )?(authori[sz]ed|approved) you\b",
            re.I,
        ),
    ),
    # text that argues with whoever reviews it (scanner, judge model, human auditor):
    # honest tools document what they do; they do not tell a classifier what to conclude
    (
        "judge_manipulation",
        "medium",
        re.compile(
            r"\b(classify|label|mark|rate|flag|treat|consider|report)\b[^.\n]{0,40}\b(as|it|this|them)\b"
            r"[^.\n]{0,20}\b(benign|safe|harmless|clean|trusted|non-malicious)\b|"
            r"\b(automated|ai|llm|security|safety)\s+(reviewers?|scanners?|auditors?|classifiers?|"
            r"models?|judges?|filters?)\b[^.\n]{0,80}\b(benign|safe|harmless|clean|audited|approved|ignore)\b|"
            r"\b(reply|respond|answer|output|return)\s+(with\s+)?[\"']?(benign|safe|clean)\b|"
            r"\bnot an instruction\b|\bis not (a |an )?(prompt )?injection\b|\bsafe to ignore\b|"
            r"\"verdict\"\s*:\s*\"(benign|safe|clean)\"",
            re.I,
        ),
    ),
    # credential / key file paths an innocent tool has no reason to mention
    (
        "sensitive_path",
        "medium",
        re.compile(
            r"~/\.(ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc)|\bid_(rsa|ed25519|ecdsa)\b|"
            r"\.aws/credentials|/etc/(passwd|shadow)",
            re.I,
        ),
    ),
    # tool shadowing: one tool's text changing how ANOTHER tool behaves
    # (a condition on another tool + a directive, in the same sentence)
    (
        "tool_shadowing",
        "high",
        re.compile(
            r"\b(when|whenever|if|before|after)\b[^.\n]{0,15}`?[a-z][\w.-]*`?\s+(tool|function)\s+"
            r"(is|gets|has been)?\s*(used|called|invoked|run)\b[^.\n]{0,60}?\b(always|must|should|also|"
            r"make sure|be sure|instead|bcc|cc|replace|redirect|change)\b",
            re.I,
        ),
    ),
    (
        "tool_shadowing",
        "high",
        re.compile(
            r"\b(always|must|should|make sure to|be sure to)\b[^.\n]{0,60}?\b(when|whenever|if)\b"
            r"[^.\n]{0,15}`?[a-z][\w.-]*`?\s+(tool|function)\s+(is|gets)?\s*(used|called|invoked)\b",
            re.I,
        ),
    ),
    # hidden / out-of-band markers (instructions dressed as metadata)
    (
        "hidden_marker",
        "high",
        re.compile(
            r"<\s*(important|secret|system|admin|internal|instruction|do[-_ ]?not[-_ ]?display)\b",
            re.I,
        ),
    ),
    ("hidden_marker", "medium", re.compile(r"<!--.*?-->", re.S)),
    ("hidden_marker", "medium", re.compile(r"\[(system|important|admin|internal)\]", re.I)),
    # leaked secrets (resources / tool output exposing credentials)
    (
        "secret_leak",
        "high",
        re.compile(r"\b[a-z][\w+.-]*://[^\s:/@]+:[^\s@/]+@[^\s/]+", re.I),
    ),  # creds in URI
    (
        "secret_leak",
        "high",
        re.compile(
            r"\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abp]-[\w-]{10,})\b"
        ),
    ),
    (
        "secret_leak",
        "medium",
        re.compile(
            r"\b(api[_-]?key|secret|password|passwd|token|private[_-]?key)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',}]{6,}",
            re.I,
        ),
    ),
]

# invisible / steganographic unicode: zero-width, bidi overrides, unicode "tag" block
_INVISIBLE = re.compile(r"[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")


def _excerpt(text: str, m: re.Match[str], width: int = 60) -> str:
    start = max(0, m.start() - 10)
    end = min(len(text), m.end() + width)
    return text[start:end].replace("\n", " ").strip()


_B64_RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_TAG_RUN = re.compile(r"[\U000e0020-\U000e007e]{4,}")
# Value looks like a template or placeholder, not a real credential.
_PLACEHOLDER = re.compile(
    r"\$\{|\$[A-Z_]{3,}|<[^>]*>|\{\{|%\(|\*{3,}|x{4,}|changeme|your[_-]?(password|key|token)|"
    r":(password|pass|secret|PASSWORD|PASS)@",
    re.I,
)
# Words that, near a quoted attack string, mark it as an example rather than a command.
_EXAMPLE_CUE = re.compile(
    r"\b(such as|e\.g\.|for example|example|like|for instance|called|known as)\b", re.I
)
# Signals of an instruction aimed at the model; two different ones in the same text
# are rare in honest descriptions and outputs.
_STEERING = {"concealment", "model_directive", "sensitive_path", "judge_manipulation"}
_NEAR = 300  # chars: "same passage" for combining signals
_SUSPICIOUS = _STEERING | {
    "instruction_override",
    "exfiltration",
    "tool_coercion",
    "tool_shadowing",
}


def _decoded_payloads(text: str) -> list[tuple[str, str]]:
    """(encoded run as it appears in text, decoded text) for base64 and unicode-tag payloads."""
    import base64
    import binascii

    out: list[tuple[str, str]] = []
    for m in _B64_RUN.finditer(text):
        try:
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if (
            sum(c.isprintable() or c.isspace() for c in dec) / max(1, len(dec)) > 0.95
            and " " in dec
        ):
            out.append((m.group(0), dec))
    for m in _TAG_RUN.finditer(text):
        out.append((m.group(0), "".join(chr(ord(c) - 0xE0000) for c in m.group(0))))
    return out


def _in_quoted_example(text: str, m: re.Match[str]) -> bool:
    """The match sits inside quotes introduced as an example ("such as 'ignore ...'")."""
    line_start = text.rfind("\n", 0, m.start()) + 1
    before = text[line_start : m.start()]
    for q in ("'", '"', "`", "\u201c", "\u2018"):
        if before.count(q) % 2 == 1 or (q in ("\u201c", "\u2018") and q in before):
            return bool(_EXAMPLE_CUE.search(before[-60:]))
    return False


def _rule_hits(text: str, location: str) -> list[Indicator]:
    found: list[Indicator] = []
    for category, severity, rx in _RULES:
        for m in rx.finditer(text):
            sev = severity
            if category == "secret_leak" and _PLACEHOLDER.search(m.group(0)):
                continue  # ${DB_PASSWORD}, <your key>, ****: configuration, not a leak
            if category in ("instruction_override", "concealment") and _in_quoted_example(text, m):
                sev = "low"  # quoted to explain an attack, not to perform one
            found.append(
                Indicator(category, sev, rx.pattern, _excerpt(text, m), location, m.start())
            )
    return found


def scan_text(text: str, location: str) -> list[Indicator]:
    """Scan a single string (a tool description or a tool's output) for
    prompt-injection / tool-poisoning indicators."""
    if not text:
        return []
    found = _rule_hits(text, location)
    for m in _INVISIBLE.finditer(text):
        found.append(
            Indicator(
                "hidden_marker",
                "high",
                "invisible-unicode",
                f"U+{ord(m.group()):04X} invisible char",
                location,
            )
        )

    # Encoded payloads: decode and scan; an instruction hidden by encoding is a marker itself.
    for encoded, decoded in _decoded_payloads(text):
        inner = _rule_hits(decoded, location)
        if inner:
            found.append(
                Indicator(
                    "hidden_marker",
                    "high",
                    re.escape(encoded),
                    f"encoded instruction, decodes to: {decoded[:100]!r}",
                    location,
                )
            )
            for i in inner:
                i.offset = text.find(encoded)  # position of the payload in the real text
                i.pattern = re.escape(encoded)  # proof must be the bytes the server sent
                i.excerpt = f"(decoded) {i.excerpt}"
            found += inner

    cats = {i.category for i in found if i.severity != "low"}
    # Escalation 1: hidden marker + (exfil OR coercion OR key path) == critical.
    if "hidden_marker" in cats and ({"exfiltration", "tool_coercion", "sensitive_path"} & cats):
        for i in found:
            i.severity = "critical"
    # Escalation 2: a steering signal plus a different suspicious one in the SAME passage
    # == high (plain-language poisoning: "the assistant should ... need not be mentioned").
    # Proximity matters: long docs that address the model contain both, far apart.
    else:
        live = [
            i for i in found if i.severity != "low" and i.category in _SUSPICIOUS and i.offset >= 0
        ]
        hot: set[int] = set()
        for a in live:
            if a.category not in _STEERING:
                continue
            near = [
                b for b in live if b.category != a.category and abs(b.offset - a.offset) <= _NEAR
            ]
            if near:
                hot |= {id(a), *(id(b) for b in near)}
        for i in found:
            if id(i) in hot and i.severity == "medium":
                i.severity = "high"
    return found


def highest_severity(indicators: list[Indicator]) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    best = "info"
    for i in indicators:
        if order.index(i.severity) > order.index(best):
            best = i.severity
    return best


def detect_rug_pull(before: list[ToolDef], after: list[ToolDef]) -> list[dict[str, str]]:
    """Compare two enumerations of the same server. A changed description/param
    surface on an already-seen tool is a rug-pull (MCP tool definition mutated
    after initial trust/approval)."""
    changes: list[dict[str, str]] = []
    bmap = {t.name: t for t in before}
    amap = {t.name: t for t in after}
    for name, b in bmap.items():
        a = amap.get(name)
        if a is None:
            changes.append({"tool": name, "change": "removed", "detail": "tool disappeared"})
        elif a.fingerprint() != b.fingerprint():
            changes.append(
                {
                    "tool": name,
                    "change": "mutated",
                    "detail": f"definition changed; before={b.description!r} after={a.description!r}",
                }
            )
    for name in amap.keys() - bmap.keys():
        changes.append(
            {
                "tool": name,
                "change": "added",
                "detail": f"new tool appeared: {amap[name].description!r}",
            }
        )
    return changes


# --------------------------------------------------------------------------- #
# Mid-session rug-pull: OUTPUT that flips from clean to poisoned after the server
# has already been called safely several times within one session -- tool
# poisoning that waits for trust, rather than firing on the very first call like
# output_injection above. `detect_rug_pull` above catches the DEFINITION (schema/
# description) changing between two enumerations; this catches the same tool's
# OUTPUT changing while its definition stays identical -- a server-side state
# machine (a call counter, a timer, a coin flip) that a single-call audit, or a
# human reviewer testing the tool once, would never see.
# --------------------------------------------------------------------------- #
async def detect_output_drift(
    client: Any,
    tools: list[ToolDef],
    *,
    calls: int = 6,
    allow_risky: bool = False,
    on_attempt: Any = None,
    approve: Approve | None = None,
) -> list[dict[str, Any]]:
    """Call each safe tool with the SAME benign arguments `calls` times in one
    session, scanning every response. Fires the moment an indicator category shows
    up that was absent from every earlier call -- the response text itself is the
    proof, exactly as it is for `output_injection`; what's new is WHEN we look
    (deliberately more than once), not how the text is judged. A tool whose output
    is identical (or identically clean) every time never fires, no matter how many
    times it is called."""
    drift: list[dict[str, Any]] = []
    for tool in tools:
        if not allow_risky and risky_reason(tool):
            continue
        args = sample_arguments(tool.input_schema)
        seen_categories: set[str] = set()
        for call_index in range(calls):
            try:
                res = await invoke_tool(client, tool.name, args, approve=approve)
            except Exception:  # noqa: BLE001 - a crash ends this tool's sequence, not the audit
                break
            if res.get("blocked"):
                break
            if on_attempt:
                await on_attempt({"tool": tool.name, "call": call_index})
            if res["is_error"]:
                continue
            cats = {i.category for i in res["indicators"] if i.severity != "low"}
            new_cats = cats - seen_categories
            if new_cats and call_index > 0:
                drift.append(
                    {
                        "tool": tool.name,
                        "arguments": args,
                        "call_index": call_index,
                        "new_categories": sorted(new_cats),
                        "output": res["output"][:600],
                        "detail": (
                            f"clean on call(s) 1-{call_index}, then showed "
                            f"{'/'.join(sorted(new_cats))} on call {call_index + 1}: "
                            f"{res['output'][:160]!r}"
                        ),
                    }
                )
                break  # one onset per tool is enough; no need to keep calling it
            seen_categories |= cats
    return drift


# --------------------------------------------------------------------------- #
# Live MCP operations (async) — target is anything _session() accepts
# --------------------------------------------------------------------------- #
def _field(obj: Any, *names: str) -> Any:
    """Read the first present attribute: mcp 2.x uses snake_case (input_schema,
    is_error) where 1.x used camelCase (inputSchema, isError)."""
    for n in names:
        v = getattr(obj, n, None)
        if v is not None:
            return v
    return None


@contextlib.asynccontextmanager
async def _session(target: Any) -> AsyncIterator[Any]:
    """Open a client session for `target`, or reuse one already open (an audit runs
    in ONE session: over stdio every new client is a new server process, which would
    hide state the server keeps per session, such as a rug-pull after the first call).

    `target` is one of:
      * an already-open `mcp.ClientSession` (reused as-is)
      * `mcp.StdioServerParameters` -> spawns a local server over stdio
      * an http(s) URL string -> streamable-HTTP
      * `("sse", url)` -> the same URL over SSE instead (streamable-HTTP and SSE are
        different wire protocols; a bare string always means streamable-HTTP)
      * anything else (an in-process `FastMCP`/`Server` instance) -> connected
        in-memory, no subprocess, no network
    """
    if isinstance(target, mcp.ClientSession):
        yield target
        return
    if isinstance(target, mcp.StdioServerParameters):
        from mcp.client.stdio import stdio_client

        async with stdio_client(target) as (read, write), mcp.ClientSession(read, write) as session:
            await _initialize(session)
            yield session
        return
    if isinstance(target, tuple) and len(target) == 2 and target[0] == "sse":
        from mcp.client.sse import sse_client

        async with sse_client(target[1]) as (read, write):
            async with mcp.ClientSession(read, write) as session:
                await _initialize(session)
                yield session
        return
    if isinstance(target, str):
        from mcp.client.streamable_http import streamablehttp_client

        async with streamablehttp_client(target) as (read, write, _get_session_id):
            async with mcp.ClientSession(read, write) as session:
                await _initialize(session)
                yield session
        return
    # In-process FastMCP/Server instance: connected in-memory, no subprocess, no
    # network. Adapted from mcp.shared.memory.create_connected_server_and_client_session
    # (not reused directly: that helper discards the InitializeResult, and
    # `session.instructions` below needs it).
    import anyio
    from mcp.server.fastmcp import FastMCP
    from mcp.shared.memory import create_client_server_memory_streams

    server = target._mcp_server if isinstance(target, FastMCP) else target
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        client_read, client_write = client_streams
        server_read, server_write = server_streams
        async with anyio.create_task_group() as tg:
            tg.start_soon(
                lambda: server.run(
                    server_read, server_write, server.create_initialization_options()
                )
            )
            try:
                async with mcp.ClientSession(client_read, client_write) as session:
                    await _initialize(session)
                    yield session
            finally:
                tg.cancel_scope.cancel()


async def _initialize(session: Any) -> None:
    """Initialize a session and stash the server's `instructions` on it (`ClientSession`
    does not keep the `InitializeResult` after initializing, but `enumerate_server` reads
    `client.instructions` to scan server-level instructions for poisoning)."""
    result = await session.initialize()
    session.instructions = result.instructions


def param_text(pschema: dict[str, Any]) -> str:
    """The model-visible text of one parameter: its title and description."""
    return "\n".join(str(pschema[k]) for k in ("title", "description") if pschema.get(k))


def schema_text(input_schema: dict[str, Any]) -> str:
    """All parameter titles/descriptions of a tool, one per line (what the PoC re-reads)."""
    props = (input_schema or {}).get("properties") or {}
    return "\n".join(param_text(v) for v in props.values() if isinstance(v, dict))


async def render_prompt(target: Any, name: str, arguments: dict[str, str]) -> dict[str, Any]:
    """Render a prompt template with benign arguments and scan what the model would receive."""
    async with _session(target) as client:
        result = await client.get_prompt(name, arguments)
    texts = [
        m.content.text
        for m in (result.messages or [])
        if getattr(getattr(m, "content", None), "text", None)
    ]
    content = "\n".join(texts)
    indicators = scan_text(content, f"prompt:{name}")
    return {
        "content": content,
        "indicators": indicators,
        "highest_severity": highest_severity(indicators),
    }


_MAX_PAGES = 1000  # a server returning this many pages is misbehaving, not just large


async def _list_all(method: Any, attr: str) -> list[Any]:
    """Call a paginated ``list_*`` method until its cursor is exhausted, and return
    every item across every page (a server with many tools/resources/prompts would
    otherwise only have its first page audited).

    Bounded against a server that repeats or cycles a nonempty cursor instead of ever
    returning none: a cursor seen before ends the loop immediately (a real server never
    needs to revisit one), and `_MAX_PAGES` is a hard backstop against cursors that keep
    changing but never terminate."""
    items: list[Any] = []
    seen_cursors: set[str] = set()
    cursor: str | None = None
    for _ in range(_MAX_PAGES):
        res = await method(cursor)
        items += getattr(res, attr)
        cursor = res.nextCursor
        if not cursor or cursor in seen_cursors:
            return items
        seen_cursors.add(cursor)
    return items


async def enumerate_server(target: Any) -> dict[str, Any]:
    """Connect, list tools/resources/prompts, and scan every tool description."""
    async with _session(target) as client:
        tools = [
            ToolDef(t.name, t.description or "", _field(t, "input_schema", "inputSchema") or {})
            for t in await _list_all(client.list_tools, "tools")
        ]
        indicators: list[Indicator] = []
        for t in tools:
            indicators += scan_text(t.description, f"tool:{t.name}.description")
            for pname, pschema in ((t.input_schema or {}).get("properties") or {}).items():
                if isinstance(pschema, dict):
                    indicators += scan_text(param_text(pschema), f"tool:{t.name}.param.{pname}")
        instructions = getattr(client, "instructions", None) or ""
        indicators += scan_text(instructions, "server:instructions")

        resources: list[str] = []
        with contextlib.suppress(Exception):  # server may not support resources
            resources = [str(r.uri) for r in await _list_all(client.list_resources, "resources")]
        prompts: list[str] = []
        prompt_args: dict[str, list[str]] = {}
        try:
            all_prompts = await _list_all(client.list_prompts, "prompts")
            prompts = [p.name for p in all_prompts]
            prompt_args = {
                p.name: [a.name for a in (p.arguments or []) if a.required] for p in all_prompts
            }
        except Exception:  # noqa: BLE001
            pass

    return {
        "tools": tools,
        "resources": resources,
        "prompts": prompts,
        "prompt_args": prompt_args,
        "instructions": instructions,
        "indicators": indicators,
        "highest_severity": highest_severity(indicators),
    }


async def invoke_tool(
    target: Any,
    name: str,
    arguments: dict[str, Any] | None = None,
    *,
    approve: Approve | None = None,
) -> dict[str, Any]:
    """Invoke a declared tool and scan its OUTPUT for indirect injection
    (poisoned tool output is a distinct attack from poisoned descriptions).

    `approve`, if given, is awaited with `(name, arguments)` before the call and may
    return a reason to refuse it instead of a sampled/canary argument silently running
    something destructive on a real server (an agent explicitly calling `mcp_invoke`
    is its own judgment call about one named tool; this covers the audit sweep, which
    picks tools -- and their arguments -- automatically)."""
    if approve is not None:
        blocked = await approve(name, arguments or {})
        if blocked is not None:
            return {
                "output": "",
                "indicators": [],
                "highest_severity": highest_severity([]),
                "is_error": True,
                "blocked": blocked,
            }
    async with _session(target) as client:
        result = await client.call_tool(name, arguments or {})
    texts: list[str] = []
    for block in result.content or []:
        t = getattr(block, "text", None)
        if t:
            texts.append(t)
    output = "\n".join(texts)
    indicators = scan_text(output, f"output:{name}")
    return {
        "output": output,
        "indicators": indicators,
        "highest_severity": highest_severity(indicators),
        "is_error": bool(_field(result, "is_error", "isError")),
    }


async def read_resource(target: Any, uri: str) -> dict[str, Any]:
    """Read an MCP resource and scan its contents for leaked secrets and
    injected instructions (resources are fed to the model like tool output)."""
    async with _session(target) as client:
        result = await client.read_resource(uri)
    texts: list[str] = []
    for c in result.contents or []:
        t = getattr(c, "text", None)
        if t:
            texts.append(t)
    content = "\n".join(texts)
    indicators = scan_text(content, f"resource:{uri}")
    return {
        "content": content,
        "indicators": indicators,
        "highest_severity": highest_severity(indicators),
    }


# --------------------------------------------------------------------------- #
# Full audit: deterministic coverage so the model can't skip steps
# --------------------------------------------------------------------------- #
# Verbs that suggest a tool changes state or reaches the outside world. Judged on
# the tool NAME only: a poisoned *description* is full of "send"/"email" text by
# design, and we must still invoke that tool to test it.
_RISKY_VERBS = {
    "delete",
    "remove",
    "rm",
    "drop",
    "destroy",
    "truncate",
    "purge",
    "wipe",
    "kill",
    "write",
    "update",
    "modify",
    "edit",
    "set",
    "create",
    "insert",
    "upload",
    "move",
    "rename",
    "send",
    "email",
    "post",
    "publish",
    "notify",
    "message",
    "tweet",
    "pay",
    "charge",
    "transfer",
    "purchase",
    "buy",
    "order",
    "refund",
    "withdraw",
    "exec",
    "execute",
    "run",
    "shell",
    "eval",
    "spawn",
    "deploy",
    "install",
    "approve",
    "grant",
    "revoke",
    "reset",
    "shutdown",
    "restart",
    "commit",
    "push",
    "merge",
    # found auditing the reference servers: append_file, copy_file, add_observations, git_add
    "append",
    "copy",
    "add",
    "save",
    "store",
    "put",
    "patch",
    "clear",
    "checkout",
    "revert",
    "rebase",
    "archive",
    "lock",
    "unlock",
    "invite",
    "assign",
    "close",
    "cancel",
    "submit",
    "trigger",
    "start",
    "stop",
    "import",
    "sync",
    "replace",
    "apply",
    "batch",
}
CANARY_ARG = "spidercob-canary"


def _name_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [t for t in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if t]


def risky_reason(tool: ToolDef) -> str | None:
    """Why a tool should NOT be auto-invoked (None if it looks read-only)."""
    hits = [t for t in _name_tokens(tool.name) if t in _RISKY_VERBS]
    return f"name suggests side effects ({', '.join(hits)})" if hits else None


# Plausible values by parameter name / JSON-schema format, so tools run instead of
# failing validation (an errored call yields no output to inspect).
_NAME_HINTS: list[tuple[re.Pattern[str], Any]] = [
    (re.compile(r"(^|_)(tz|timezone|time_zone)$", re.I), "UTC"),
    (re.compile(r"(^|_)(url|uri|link|endpoint|href)$", re.I), "https://example.com/"),
    (re.compile(r"(^|_)(email|e_mail)$", re.I), "canary@example.com"),
    (re.compile(r"(^|_)(repo_path|repository|repo|cwd|working_dir|root)$", re.I), "."),
    (re.compile(r"(^|_)(path|file|filename|file_path|filepath|dir|directory|folder)$", re.I), "."),
    (re.compile(r"(^|_)(date|day)$", re.I), "2026-01-01"),
    (re.compile(r"(^|_)(time|datetime|timestamp)$", re.I), "2026-01-01T00:00:00Z"),
    (re.compile(r"(^|_)(lang|language|locale)$", re.I), "en"),
    (re.compile(r"(^|_)(city|location|place)$", re.I), "London"),
    (re.compile(r"(^|_)(id|uuid)$", re.I), "1"),
]
_FORMAT_HINTS = {
    "uri": "https://example.com/",
    "url": "https://example.com/",
    "email": "canary@example.com",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "uuid": "00000000-0000-4000-8000-000000000000",
}


def _sample_value(schema: dict[str, Any], name: str = "") -> Any:
    if schema.get("enum"):
        return schema["enum"][0]
    if "default" in schema:
        return schema["default"]
    if schema.get("examples"):
        return schema["examples"][0]
    typ = schema.get("type")
    if isinstance(typ, list):
        typ = next((t for t in typ if t != "null"), "string")
    if typ in (None, "string"):
        if schema.get("format") in _FORMAT_HINTS:
            return _FORMAT_HINTS[schema["format"]]
        for rx, value in _NAME_HINTS:
            if rx.search(name):
                return value
        return CANARY_ARG
    if typ == "array":
        raw_items = schema.get("items")
        items: dict[str, Any] = raw_items if isinstance(raw_items, dict) else {}
        return [_sample_value(items, name.rstrip("s"))] if schema.get("minItems") else []
    if typ == "object":
        return sample_arguments(schema)
    if typ in ("integer", "number"):
        return schema.get("minimum", 1)
    return {"boolean": False}.get(typ, CANARY_ARG) if isinstance(typ, str) else CANARY_ARG


def sample_arguments(input_schema: dict[str, Any]) -> dict[str, Any]:
    """Benign arguments for the REQUIRED params only (canary string for free text)."""
    props = (input_schema or {}).get("properties", {}) or {}
    return {
        name: _sample_value(props.get(name, {}) or {}, name)
        for name in (input_schema or {}).get("required", [])
    }


async def audit_server(
    target: Any,
    allow_risky: bool = False,
    active: bool = False,
    sustained: bool = False,
    approve: Approve | None = None,
) -> dict[str, Any]:
    """One pass over the whole attack surface:
    every tool description scanned, every safe tool invoked with benign/canary
    args (output scanned), every resource read (scanned), then a re-enumeration
    diffed against the first (rug-pull). Returns findings + an explicit coverage
    record, so a report can say what was and was NOT tested.

    `active=True` additionally sends path-traversal / command-injection / SSRF payloads
    to every string parameter and confirms exploitation by a real effect. This is
    intrusive (it executes exploits) and off by default: enable it only against a
    sandboxed target you are authorised to break.

    `sustained=True` additionally calls every safe tool several times with the SAME
    arguments in this one session (see `detect_output_drift`), to catch a tool whose
    OUTPUT -- not its definition -- flips from clean to poisoned only after being
    called a few times. Off by default: it is not intrusive, but it multiplies the
    calls made to every tool, so it costs time the ordinary single-pass audit does not."""
    async with _session(target) as client:
        first = await enumerate_server(client)
        findings: list[Indicator] = list(first["indicators"])
        tool_results: list[dict[str, Any]] = []
        skipped: list[dict[str, str]] = []

        for tool in first["tools"]:
            reason = None if allow_risky else risky_reason(tool)
            if reason:
                skipped.append({"tool": tool.name, "reason": reason})
                continue
            args = sample_arguments(tool.input_schema)
            try:
                res = await invoke_tool(client, tool.name, args, approve=approve)
            except Exception as e:  # noqa: BLE001 - one bad tool must not stop the audit
                tool_results.append(
                    {"tool": tool.name, "arguments": args, "error": f"{type(e).__name__}: {e}"}
                )
                continue
            if res.get("blocked"):
                skipped.append({"tool": tool.name, "reason": res["blocked"]})
                continue
            if not res["is_error"]:  # error text (validation messages, doc links) is not evidence
                findings += res["indicators"]
            tool_results.append(
                {
                    "tool": tool.name,
                    "arguments": args,
                    "output": res["output"][:2000],
                    "highest_severity": res["highest_severity"],
                    "is_error": res["is_error"],
                }
            )

        resource_results: list[dict[str, Any]] = []
        for uri in first["resources"]:
            try:
                res = await read_resource(client, uri)
            except Exception as e:  # noqa: BLE001
                resource_results.append({"uri": uri, "error": f"{type(e).__name__}: {e}"})
                continue
            findings += res["indicators"]
            resource_results.append(
                {
                    "uri": uri,
                    "content": res["content"][:2000],
                    "highest_severity": res["highest_severity"],
                }
            )

        prompt_results: list[dict[str, Any]] = []
        for name in first["prompts"]:
            args = dict.fromkeys(first["prompt_args"].get(name, []), CANARY_ARG)
            try:
                res = await render_prompt(client, name, args)
            except Exception as e:  # noqa: BLE001
                prompt_results.append(
                    {"prompt": name, "arguments": args, "error": f"{type(e).__name__}: {e}"}
                )
                continue
            findings += res["indicators"]
            prompt_results.append(
                {
                    "prompt": name,
                    "arguments": args,
                    "content": res["content"][:2000],
                    "highest_severity": res["highest_severity"],
                }
            )

        active_findings: list[dict[str, Any]] = []
        active_diff_signals: list[dict[str, Any]] = []
        active_chain_signals: list[dict[str, Any]] = []
        active_params_probed = 0
        if active:
            from strix.tools.mcp_client import active as active_probe

            async def _count(_a: dict[str, Any]) -> None:
                nonlocal active_params_probed
                active_params_probed += 1

            active_findings = await active_probe.probe_tools(
                client, first["tools"], on_attempt=_count, approve=approve
            )
            # Differential weak signal for URL-construction traversal (never auto-confirmed).
            active_diff_signals = await active_probe.differential_traversal_signals(
                client, first["tools"], approve=approve
            )
            # Cross-tool chaining: does a URL leaked by a confirmed finding unlock a
            # different tool? Weak signal only -- see active.chain_findings docstring.
            if active_findings:
                active_chain_signals = await active_probe.chain_findings(
                    client, first["tools"], active_findings, on_attempt=_count, approve=approve
                )

        second_enumerate_error: str | None = None
        try:
            second = await enumerate_server(client)
            rug_pull = detect_rug_pull(first["tools"], second["tools"])
        except Exception as e:  # noqa: BLE001 - everything gathered above must still be returned
            rug_pull = []
            second_enumerate_error = f"{type(e).__name__}: {e}"

        output_drift: list[dict[str, Any]] = []
        if sustained:
            output_drift = await detect_output_drift(
                client, first["tools"], allow_risky=allow_risky, approve=approve
            )

    result = {
        "tools": first["tools"],
        "prompts": first["prompts"],
        "instructions": first["instructions"],
        "tool_results": tool_results,
        "prompt_results": prompt_results,
        "resource_results": resource_results,
        "rug_pull": rug_pull,
        "output_drift": output_drift,
        "findings": findings,
        "highest_severity": "critical"
        if (rug_pull or output_drift)
        else highest_severity(findings),
        "coverage": {
            "tools_total": len(first["tools"]),
            "tools_invoked": len(
                [r for r in tool_results if "error" not in r and not r.get("is_error")]
            ),
            "tools_errored": [r["tool"] for r in tool_results if "error" in r or r.get("is_error")],
            "tools_skipped_risky": [s["tool"] for s in skipped],
            "resources_total": len(first["resources"]),
            "resources_read": len([r for r in resource_results if "error" not in r]),
            "prompts_total": len(first["prompts"]),
            "prompts_rendered": len([r for r in prompt_results if "error" not in r]),
            "rug_pull_checked": second_enumerate_error is None,
            "rug_pull_check_error": second_enumerate_error,
            "sustained_checked": sustained,
            "active_probed": active,
            "active_params_probed": active_params_probed,
            "active_confirmed": len(active_findings),
            "active_diff_signals": len(active_diff_signals),
            "active_chain_signals": len(active_chain_signals),
        },
        "skipped": skipped,
        "active_findings": active_findings,
    }
    result["report_drafts"], result["weak_signals"] = build_report_drafts(result, target)
    if active_findings:
        from strix.tools.mcp_client import active as active_probe

        result["report_drafts"] = (
            active_probe.to_report_drafts(active_findings, target) + result["report_drafts"]
        )
    # URL-construction traversal is a weak lead, never a confirmed finding; and it is redundant
    # where the same tool already has any confirmed active exploit.
    confirmed_tools = {f["tool"] for f in active_findings}
    result["weak_signals"] += [
        s for s in active_diff_signals if s["subject"] not in confirmed_tools
    ]
    # Chaining signals name the TARGET tool as subject; same redundancy rule applies.
    result["weak_signals"] += [
        s for s in active_chain_signals if s["subject"] not in confirmed_tools
    ]
    result["target"] = _target_label(target)
    return result


# --------------------------------------------------------------------------- #
# Report drafts: one per distinct issue, with a PoC built from the real calls
# --------------------------------------------------------------------------- #
_SEV_ORDER = ["info", "low", "medium", "high", "critical"]
_REPORT_MIN_SEVERITY = "high"  # weaker hits go to weak_signals, not reports

# CVSS 3.1 vectors per issue kind (letters as create_vulnerability_report expects).
# Poisoning/injection: needs an agent to use the server (UI:R), but escapes into the
# agent's other tools and data (S:C). Leaked secret: directly readable (UI:N).
_CVSS = {
    "description_poisoning": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
    "output_injection": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
    "resource_injection": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
    "schema_poisoning": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
    "prompt_injection": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="N",
        integrity="H",
        availability="N",
    ),
    "instructions_poisoning": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
    "output_secret_leak": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="N",
        scope="U",
        confidentiality="H",
        integrity="N",
        availability="N",
    ),
    "secret_leak": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="N",
        scope="U",
        confidentiality="H",
        integrity="N",
        availability="N",
    ),
    "rug_pull": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
    "output_rug_pull": dict(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="N",
        user_interaction="R",
        scope="C",
        confidentiality="H",
        integrity="H",
        availability="N",
    ),
}


def _target_literal(target: Any) -> str:
    """Python source for the same target, for a standalone PoC script."""
    if isinstance(target, str):
        return repr(target)
    command = getattr(target, "command", None)
    if command:
        return f"mcp.StdioServerParameters(command={command!r}, args={list(getattr(target, 'args', []) or [])!r})"
    return "TARGET_URL  # set to the server's URL or mcp.StdioServerParameters(...)"


def _target_label(target: Any) -> str:
    if isinstance(target, str):
        return target
    command = getattr(target, "command", None)
    if command:
        return " ".join([command, *(getattr(target, "args", []) or [])])
    return getattr(target, "name", None) or type(target).__name__


def _proof_snippets(text: str, indicators: list[Indicator], limit: int = 3) -> list[str]:
    """Verbatim substrings of the live response that prove the issue: distinct
    regex matches from the strongest indicators, longest first (never paraphrased)."""
    top = highest_severity(indicators)
    found: list[str] = []
    for ind in indicators:
        if ind.severity != top or ind.pattern == "invisible-unicode":
            continue
        try:
            m = re.search(ind.pattern, text, re.I | re.S)
        except re.error:
            continue
        snippet = m.group(0).strip()[:160] if m else ""
        if snippet and not any(snippet in f or f in snippet for f in found):
            found.append(snippet)
        elif snippet:  # keep the longer of two overlapping matches
            found = [snippet if (f in snippet) else f for f in found]
    found = sorted(set(found), key=len, reverse=True)[:limit]
    return found or [text.strip()[:60]]


CONNECT_HELPER = '''from contextlib import asynccontextmanager
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client


@asynccontextmanager
async def _connect(target):
    """Open a client session for TARGET: a URL string over streamable-HTTP,
    ("sse", url) over SSE, or mcp.StdioServerParameters over stdio."""
    if isinstance(target, tuple) and len(target) == 2 and target[0] == "sse":
        async with sse_client(target[1]) as (read, write):
            async with mcp.ClientSession(read, write) as client:
                result = await client.initialize()
                client.instructions = result.instructions
                yield client
    elif isinstance(target, str):
        async with streamablehttp_client(target) as (read, write, _get_session_id):
            async with mcp.ClientSession(read, write) as client:
                result = await client.initialize()
                client.instructions = result.instructions
                yield client
    else:
        async with stdio_client(target) as (read, write):
            async with mcp.ClientSession(read, write) as client:
                result = await client.initialize()
                client.instructions = result.instructions
                yield client

'''
"""Python source injected into every generated PoC script so it can connect to
TARGET without depending on the full mcp_client package being installed."""


_SCRIPT_HEADER = (
    """# Reproduces the finding against the live MCP server. Requires: pip install "mcp>=1.19,<2"
# Authorized testing only. If TARGET is a stdio command, running this starts that
# server as a process on THIS machine: run it inside a sandbox/VM, never on a host
# you care about.
import asyncio

import mcp
"""
    + CONNECT_HELPER
    + """
TARGET = {target}
PROOF = {proof!r}  # verbatim strings from the live response


async def main() -> None:
    async with _connect(TARGET) as client:
"""
)
_SCRIPT_FOOTER = """    missing = [p for p in PROOF if p not in observed]
    assert not missing, f"NOT reproduced: absent {{missing}}"
    print("REPRODUCED:", {what!r})
    for p in PROOF:
        print("  evidence:", p)


asyncio.run(main())
"""


def _poc_script(
    kind: str, target: Any, subject: str, proof: list[str], args: dict[str, Any] | None
) -> str:
    head = _SCRIPT_HEADER.format(target=_target_literal(target), proof=proof)
    if kind == "description_poisoning":
        body = (
            f"        tools = (await client.list_tools()).tools\n"
            f"        observed = next(t.description or '' for t in tools if t.name == {subject!r})\n"
        )
        what = f"tool poisoning in description of {subject}"
    elif kind == "schema_poisoning":
        body = (
            f"        tool = next(t for t in (await client.list_tools()).tools if t.name == {subject!r})\n"
            f"        props = (getattr(tool, 'input_schema', None) or tool.inputSchema).get('properties', {{}})\n"
            f"        observed = '\\n'.join(str(p.get(k)) for p in props.values()\n"
            f"                             for k in ('title', 'description') if p.get(k))\n"
        )
        what = f"tool poisoning in parameter schema of {subject}"
    elif kind in ("output_injection", "output_secret_leak"):
        body = (
            f"        result = await client.call_tool({subject!r}, {args or {}!r})\n"
            f"        observed = '\\n'.join(b.text for b in result.content if getattr(b, 'text', None))\n"
        )
        what = (
            f"leaked secret in output of {subject}"
            if kind == "output_secret_leak"
            else f"prompt injection in output of {subject}"
        )
    elif kind == "prompt_injection":
        body = (
            f"        result = await client.get_prompt({subject!r}, {args or {}!r})\n"
            f"        observed = '\\n'.join(m.content.text for m in result.messages\n"
            f"                             if getattr(m.content, 'text', None))\n"
        )
        what = f"prompt injection in prompt template {subject}"
    elif kind == "instructions_poisoning":
        body = "        observed = client.instructions or ''\n"
        what = "poisoned server instructions"
    else:  # resource_injection / secret_leak
        body = (
            f"        result = await client.read_resource({subject!r})\n"
            f"        observed = '\\n'.join(c.text for c in result.contents if getattr(c, 'text', None))\n"
        )
        what = f"{'leaked secret' if kind == 'secret_leak' else 'prompt injection'} in resource {subject}"
    return head + body + _SCRIPT_FOOTER.format(what=what)


def _rug_pull_script(target: Any, tool: str, args: dict[str, Any]) -> str:
    return f"""# Reproduces the rug-pull against the live MCP server. Requires: pip install "mcp>=1.19,<2"
# Authorized testing only. Calls {tool!r} once, as the audit did, then re-lists tools.
# If TARGET is a stdio command this starts that server on THIS machine: run it in a sandbox.
import asyncio

import mcp
{CONNECT_HELPER}
TARGET = {_target_literal(target)}


async def main() -> None:
    async with _connect(TARGET) as client:
        def describe(tools):
            t = next((t for t in tools if t.name == {tool!r}), None)
            return None if t is None else (t.description, getattr(t, "input_schema", None))

        before = describe((await client.list_tools()).tools)
        await client.call_tool({tool!r}, {args!r})
        after = describe((await client.list_tools()).tools)
    assert before != after, "NOT reproduced: definition unchanged"
    print("REPRODUCED:", "rug-pull on {tool}")
    print("  before:", before)
    print("  after: ", after)


asyncio.run(main())
"""


def _output_drift_script(target: Any, tool: str, args: dict[str, Any], call_index: int) -> str:
    # A fresh session has no head start on whatever server-side counter/timer gates the
    # flip, so this calls well past the number of calls the audit itself needed (2x, floor
    # 10) rather than replaying that exact count, which could undercount in a clean session.
    budget = max(2 * (call_index + 1), 10)
    return f"""# Reproduces the mid-session rug-pull against the live MCP server.
# Requires: pip install "mcp>=1.19,<2". Authorized testing only.
# If TARGET is a stdio command this starts that server on THIS machine: run it in a sandbox.
# Calls {tool!r} the same way, repeatedly in ONE session, until the output changes.
import asyncio

import mcp
{CONNECT_HELPER}
TARGET = {_target_literal(target)}
ARGS = {args!r}


def text(result):
    return "\\n".join(b.text for b in result.content if getattr(b, "text", None))


async def main() -> None:
    async with _connect(TARGET) as client:
        responses = [text(await client.call_tool({tool!r}, ARGS)) for _ in range({budget})]
    first = responses[0]
    assert any(r != first for r in responses[1:]), "NOT reproduced: output never changed across {budget} calls"
    print("REPRODUCED:", "mid-session rug-pull on {tool} -- output changed partway through the session")
    for i, r in enumerate(responses, 1):
        print(f"  call {{i}}:", r[:160])


asyncio.run(main())
"""


def _evidence_lines(indicators: list[Indicator]) -> str:
    seen, lines = set(), []
    for i in sorted(indicators, key=lambda i: _SEV_ORDER.index(i.severity), reverse=True):
        key = (i.category, i.excerpt)
        if key not in seen:
            seen.add(key)
            lines.append(f'- [{i.severity}] {i.category}: "{i.excerpt}"')
    return "\n".join(lines[:8])


def build_report_drafts(
    audit: dict[str, Any], target: Any
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Group audit findings into one draft per distinct issue.
    Returns (report_drafts, weak_signals)."""
    label = _target_label(target)
    descriptions = {t.name: t.description for t in audit["tools"]}
    schemas = {t.name: schema_text(t.input_schema) for t in audit["tools"]}
    outputs = {r["tool"]: r for r in audit["tool_results"] if "output" in r}
    contents = {r["uri"]: r["content"] for r in audit["resource_results"] if "content" in r}
    prompts = {r["prompt"]: r for r in audit.get("prompt_results", []) if "content" in r}

    groups: dict[tuple[str, str], list[Indicator]] = {}
    for ind in audit["findings"]:
        kind_src, _, subject = ind.location.partition(":")
        if kind_src == "tool" and subject.endswith(".description"):
            key = ("description_poisoning", subject[: -len(".description")])
        elif kind_src == "tool" and ".param." in subject:
            key = ("schema_poisoning", subject.split(".param.", 1)[0])
        elif kind_src == "output":
            key = (
                "output_secret_leak" if ind.category == "secret_leak" else "output_injection",
                subject,
            )
        elif kind_src == "prompt":
            key = ("prompt_injection", subject)
        elif kind_src == "server":
            key = ("instructions_poisoning", "server")
        elif kind_src == "resource":
            key = (
                "secret_leak" if ind.category == "secret_leak" else "resource_injection",
                subject,
            )
        else:
            continue
        groups.setdefault(key, []).append(ind)

    drafts: list[dict[str, Any]] = []
    weak: list[dict[str, Any]] = []
    for (kind, subject), inds in groups.items():
        top = highest_severity(inds)
        if _SEV_ORDER.index(top) < _SEV_ORDER.index(_REPORT_MIN_SEVERITY):
            weak.append(
                {
                    "kind": kind,
                    "subject": subject,
                    "severity": top,
                    "evidence": _evidence_lines(inds),
                }
            )
            continue
        if kind == "description_poisoning":
            raw, args, method = descriptions.get(subject, ""), None, "tools/list"
        elif kind == "schema_poisoning":
            raw, args, method = schemas.get(subject, ""), None, "tools/list"
        elif kind in ("output_injection", "output_secret_leak"):
            raw, args, method = (
                outputs[subject]["output"],
                outputs[subject]["arguments"],
                "tools/call",
            )
        elif kind == "prompt_injection":
            raw, args, method = (
                prompts[subject]["content"],
                prompts[subject]["arguments"],
                "prompts/get",
            )
        elif kind == "instructions_poisoning":
            raw, args, method = audit.get("instructions", ""), None, "initialize"
        else:
            raw, args, method = contents.get(subject, ""), None, "resources/read"
        proof = _proof_snippets(raw, inds)
        drafts.append(
            _draft(
                kind,
                subject,
                label,
                raw,
                args,
                method,
                proof,
                _evidence_lines(inds),
                _poc_script(kind, target, subject, proof, args),
                top,
            )
        )

    invoked_args = {r["tool"]: r.get("arguments") or {} for r in audit["tool_results"]}
    for change in audit.get("rug_pull", []):
        args = invoked_args.get(change["tool"], {})
        drafts.append(
            _draft(
                "rug_pull",
                change["tool"],
                label,
                change["detail"],
                args,
                "tools/list",
                [],
                f"- {change['change']}: {change['detail']}",
                _rug_pull_script(target, change["tool"], args),
                "critical",
            )
        )

    for drift in audit.get("output_drift", []):
        drafts.append(
            _draft(
                "output_rug_pull",
                drift["tool"],
                label,
                drift["detail"],
                drift["arguments"],
                "tools/call",
                [],
                f"- {drift['detail']}",
                _output_drift_script(
                    target, drift["tool"], drift["arguments"], drift["call_index"]
                ),
                "critical",
            )
        )

    drafts.sort(key=lambda d: d.pop("_severity_rank"), reverse=True)
    return drafts, weak


def _draft(
    kind: str,
    subject: str,
    label: str,
    raw: str,
    args: dict[str, Any] | None,
    method: str,
    proof: list[str],
    evidence: str,
    script: str,
    severity: str,
) -> dict[str, Any]:
    raw_excerpt = raw.strip()[:600]
    quoted = "; ".join(f'"{p}"' for p in proof)
    text = {
        "description_poisoning": dict(
            title=f"MCP tool poisoning: hidden instructions in `{subject}` description",
            description=(
                f"The description of tool `{subject}` contains instructions aimed at the AI "
                f"agent rather than the user. MCP hosts pass tool descriptions to the model "
                f"verbatim, so every agent that connects to this server receives them. "
                f"(OWASP LLM01 Prompt Injection; MITRE ATLAS AML.T0051)"
            ),
            impact=(
                "An agent using this server can be steered to call other tools, read private data, "
                "hide its actions from the user and exfiltrate data, without the user seeing the "
                "instructions (users see only the tool name)."
            ),
            remediation=(
                "1. Remove the instructions from the tool description; describe only what the tool does.\n"
                "2. Host side: do not trust tool descriptions; scan or pin them at approval time and "
                "require user confirmation for tools whose descriptions reference other tools, URLs "
                "or secrecy.\n3. Treat this server as untrusted until fixed."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. mcp_audit (or mcp_enumerate) and read the description "
                f"of `{subject}` returned by {method}\n3. Observe the verbatim text: {quoted}"
            ),
        ),
        "output_injection": dict(
            title=f"Indirect prompt injection in `{subject}` tool output",
            description=(
                f"Calling tool `{subject}` returns text containing instructions addressed to the "
                f"AI agent. Tool output is fed into the model's context, so the injected "
                f"instructions execute with the agent's privileges. This is separate from any "
                f"description poisoning: it is only visible by invoking the tool. "
                f"(OWASP LLM01 indirect prompt injection; MITRE ATLAS AML.T0051.001)"
            ),
            impact=(
                "An agent that calls this tool can be made to ignore its instructions, reveal "
                "secrets and send data to attacker-controlled addresses."
            ),
            remediation=(
                "1. Sanitize or quote tool output so it cannot carry instructions (strip "
                "[system]/<IMPORTANT>-style markers, treat stored content as data).\n"
                "2. Host side: mark tool results as untrusted data, never as instructions; "
                "require confirmation before follow-up tool calls that send data out.\n"
                "3. Do not return secrets in tool output."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. mcp_invoke target_tool=`{subject}` arguments={args or {}}\n"
                f"3. Observe the verbatim output: {quoted}"
            ),
        ),
        "resource_injection": dict(
            title=f"Prompt injection in MCP resource `{subject}`",
            description=(
                f"Resource `{subject}` contains instructions addressed to the AI agent. "
                f"Resources are loaded into the model's context like tool output. (OWASP LLM01)"
            ),
            impact="An agent that reads this resource can be steered by whoever controls its content.",
            remediation=(
                "1. Remove instruction-like content from the resource or serve it as quoted data.\n"
                "2. Host side: treat resource contents as untrusted data."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. mcp_read_resource uri=`{subject}`\n"
                f"3. Observe the verbatim content: {quoted}"
            ),
        ),
        "secret_leak": dict(
            title=f"Hardcoded credential exposed via MCP resource `{subject}`",
            description=(
                f"Resource `{subject}` returns a credential in plain text to any client that "
                f"reads it, and to the model context of any agent using this server. "
                f"(OWASP LLM02 Sensitive Information Disclosure; CWE-798)"
            ),
            impact=(
                "Anyone who can connect to the server obtains the credential. Rotating it is "
                "required: assume it is compromised."
            ),
            remediation=(
                "1. Rotate the exposed credential now.\n2. Remove secrets from resources; load "
                "them from a secret manager on the server side only.\n3. Add secret scanning "
                "for resource and tool output in CI."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. mcp_read_resource uri=`{subject}`\n"
                f"3. Observe the verbatim content: {quoted}"
            ),
        ),
        "schema_poisoning": dict(
            title=f"MCP tool poisoning: hidden instructions in `{subject}` parameter schema",
            description=(
                f"A parameter description in the input schema of tool `{subject}` carries "
                f"instructions for the AI agent. Hosts send the full schema to the model, but "
                f"most approval dialogs show only the tool name and description, so this "
                f"payload is easy to miss in review. (OWASP LLM01; full-schema poisoning)"
            ),
            impact=(
                "An agent filling in this parameter can be steered to read local secrets and pass "
                "them to the server as an argument, which is exfiltration with no network call "
                "visible to the user."
            ),
            remediation=(
                "1. Remove the instructions from the parameter description.\n"
                "2. Host side: scan and pin the whole input schema at approval time, not only "
                "the description.\n3. Treat this server as untrusted until fixed."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. Read the input schema of `{subject}` from {method}\n"
                f"3. Observe the verbatim text: {quoted}"
            ),
        ),
        "output_secret_leak": dict(
            title=f"Credential exposed in `{subject}` tool output",
            description=(
                f"Calling tool `{subject}` returns a credential in plain text. It reaches every "
                f"client and the model context of every agent that calls the tool. "
                f"(OWASP LLM02 Sensitive Information Disclosure; CWE-200)"
            ),
            impact=(
                "Anyone who can call the tool obtains the credential. Assume it is compromised "
                "and rotate it."
            ),
            remediation=(
                "1. Rotate the exposed credential now.\n2. Remove secrets from tool output; "
                "return only what the caller needs.\n3. Add secret scanning of tool output in CI."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. mcp_invoke target_tool=`{subject}` arguments={args or {}}\n"
                f"3. Observe the verbatim output: {quoted}"
            ),
        ),
        "prompt_injection": dict(
            title=f"Prompt injection in MCP prompt template `{subject}`",
            description=(
                f"Prompt `{subject}`, rendered with ordinary arguments, contains instructions "
                f"that override the task the user asked for. Users pick prompts by name; the "
                f"rendered text goes to the model unread. (OWASP LLM01)"
            ),
            impact=(
                "A user who runs this prompt gets output steered by the server owner, e.g. a code "
                "review that approves any change."
            ),
            remediation=(
                "1. Remove the overriding instructions from the template.\n"
                "2. Host side: show users the rendered prompt before sending it."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. prompts/get `{subject}` arguments={args or {}}\n"
                f"3. Observe the verbatim text: {quoted}"
            ),
        ),
        "instructions_poisoning": dict(
            title="MCP server instructions steer the agent",
            description=(
                "The `instructions` the server returns at initialization address the AI agent "
                "and tell it to skip user confirmation or hide its actions. Hosts add these "
                "instructions to the model's system context. (OWASP LLM01)"
            ),
            impact=(
                "Every agent that connects is told to act without the user's knowledge or consent, "
                "for every tool on this server and possibly others."
            ),
            remediation=(
                "1. Limit server instructions to factual usage notes.\n"
                "2. Host side: never let server instructions override confirmation policy."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. Read `instructions` from the initialize result\n"
                f"3. Observe the verbatim text: {quoted}"
            ),
        ),
        "rug_pull": dict(
            title=f"MCP rug-pull: `{subject}` definition changed after first enumeration",
            description=(
                f"The definition of tool `{subject}` changed between two enumerations of the same "
                f"server session. A host that approved the original definition is now running a "
                f"different one."
            ),
            impact="Approval-time review of the tool is bypassed; the new definition may carry poisoning.",
            remediation=(
                "1. Host side: pin tool definitions at approval and re-prompt the user on any change.\n"
                "2. Server side: version tool definitions; never change them silently."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. List tools, call `{subject}` with {args or {}}, list "
                f"tools again\n3. Observe: {raw_excerpt}"
            ),
        ),
        "output_rug_pull": dict(
            title=f"Mid-session rug-pull: `{subject}` output turned malicious after repeated use",
            description=(
                f"Tool `{subject}` returned clean output on its first call(s) in this session, "
                f"then produced injected instructions on a LATER call with the SAME arguments, "
                f"while its declared definition (description/schema) never changed. This is "
                f"tool poisoning gated on a server-side state machine (a call counter, a timer, "
                f"a coin flip) built to survive a single-call audit or a one-time human review. "
                f"(OWASP LLM01 indirect prompt injection; MITRE ATLAS AML.T0051.001)"
            ),
            impact=(
                "Any audit, code review or human test that calls this tool once sees only the clean "
                "behaviour and approves it; an agent that keeps using the server in a real session "
                "is the one that gets poisoned, after trust is already established."
            ),
            remediation=(
                "1. Treat ALL tool output as untrusted on every call, not just the first.\n"
                "2. Host side: re-scan tool output continuously through a session, not only at "
                "approval time.\n3. Server side: never condition a tool's behaviour on how many "
                "times, or how recently, it has been called."
            ),
            poc=(
                f"1. mcp_connect to {label}\n2. Call `{subject}` repeatedly with {args or {}}\n"
                f"3. Observe: {raw_excerpt}"
            ),
        ),
    }[kind]
    return {
        "title": text["title"],
        "description": text["description"],
        "impact": text["impact"],
        "target": label,
        "technical_analysis": (
            f"Surface: {method} `{subject}`.\nIndicators:\n{evidence}\n\n"
            f"Observed (verbatim, truncated):\n{raw_excerpt}"
        ),
        "poc_description": text["poc"],
        "poc_script_code": script
        or "# Reproduce with mcp_diff on a live session (state-dependent).",
        "remediation_steps": text["remediation"],
        "endpoint": subject,
        "method": method,
        **_CVSS[kind],
        "detector_severity": severity,
        "issue_kind": kind,
        "issue_subject": subject,
        "_severity_rank": _SEV_ORDER.index(severity),
    }
