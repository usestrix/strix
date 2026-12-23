# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Build SandboxAgents for root + child Strix runs."""

from __future__ import annotations

import copy
import dataclasses
import inspect
import json
import logging
import re
from typing import TYPE_CHECKING, Any, cast

from agents.agent import ToolsToFinalOutputResult
from agents.sandbox import SandboxAgent
from agents.sandbox.capabilities import Filesystem, Shell
from agents.sandbox.errors import InvalidManifestPathError
from agents.sandbox.session.pty_types import PTY_YIELD_TIME_MS_MAX
from agents.tool import CustomTool, FunctionTool, Tool
from pydantic import ValidationError

from strix.agents.prompt import render_system_prompt
from strix.config import load_settings
from strix.config.tool_call_arguments import describe_malformed_arguments
from strix.core.ablation import disabled_tools
from strix.core.action_approvals import check_action, separate_tool_timeout
from strix.core.agent_processes import tag_command
from strix.core.found_secrets import capture as capture_found_secrets
from strix.core.scope_policy import secret_refusal
from strix.core.secrets_vault import UnknownPlaceholderError, get_vault
from strix.report.cvss_rating import get_cvss_version
from strix.tools.agents_graph.tools import (
    agent_finish,
    create_agent,
    send_message_to_agent,
    stop_agent,
    view_agent_graph,
    wait_for_agents,
)
from strix.tools.app_model.tools import list_invariants, record_invariant
from strix.tools.attack_chains.tools import list_attack_chains, record_attack_chain
from strix.tools.coverage.tools import (
    list_coverage,
    record_attempt,
    record_coverage,
    update_coverage,
)
from strix.tools.diff_replay.tools import diff_replay
from strix.tools.finish.tool import finish_scan
from strix.tools.load_skill.tool import load_skill
from strix.tools.mcp import (
    call_mcp,
    describe_mcp,
    get_mcp_tool_schema,
    list_mcps,
    search_mcp_tools,
)
from strix.tools.notes.tools import (
    create_note,
    delete_note,
    get_note,
    list_notes,
    update_note,
)
from strix.tools.nullish import is_nullish
from strix.tools.output_store import bound_and_store, bound_text
from strix.tools.probe_anomalies.tools import probe_anomalies
from strix.tools.proxy.tools import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    target_health,
    view_request,
    view_sitemap_entry,
)
from strix.tools.reporting.tool import (
    create_dependency_report,
    create_vulnerability_report,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)
from strix.tools.target_facts.tools import get_prior_target_facts, record_target_fact
from strix.tools.test_objects.tools import register_test_object, with_registration_reminder
from strix.tools.thinking.tool import think
from strix.tools.threat_model.tools import (
    amend_threat_model,
    get_threat_model,
    save_threat_model,
)
from strix.tools.todo.tools import (
    create_todo,
    delete_todo,
    list_todos,
    mark_todo_done,
    mark_todo_pending,
    update_todo,
)
from strix.tools.wait_for_user.tool import wait_for_user
from strix.tools.web_search.tool import web_get_contents, web_search


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from agents import RunContextWrapper
    from agents.tool import FunctionToolResult


logger = logging.getLogger(__name__)


_CUSTOM_TOOL_INPUT_FIELD_BY_NAME = {
    "apply_patch": "patch",
}
_DEFAULT_CUSTOM_TOOL_INPUT_FIELD = "input"


def _custom_tool_input_field(tool: CustomTool) -> str:
    return _CUSTOM_TOOL_INPUT_FIELD_BY_NAME.get(tool.name, _DEFAULT_CUSTOM_TOOL_INPUT_FIELD)


def _raw_input_schema(tool: CustomTool) -> dict[str, Any]:
    input_field = _custom_tool_input_field(tool)
    return {
        "type": "object",
        "properties": {
            input_field: {
                "type": "string",
                "description": (
                    f"Complete `{tool.name}` payload. Follow the tool description exactly."
                ),
            },
        },
        "required": [input_field],
        "additionalProperties": False,
    }


def _extract_custom_input(tool: CustomTool, raw_input: str | dict[str, Any]) -> str:
    if isinstance(raw_input, str):
        try:
            parsed = json.loads(raw_input)
        except json.JSONDecodeError:
            return ""
    else:
        parsed = raw_input
    value = parsed.get(_custom_tool_input_field(tool))
    return value if isinstance(value, str) else ""


def _tool_output_limits() -> tuple[int, int]:
    context = load_settings().context
    return context.tool_output_max_lines, context.tool_output_max_bytes


async def _bound_result(result: Any) -> Any:
    if not isinstance(result, str):
        return result
    # Mask before bounding: the bounded copy spills the full text into the sandbox.
    result = get_vault().mask(capture_found_secrets(result))
    max_lines, max_bytes = _tool_output_limits()
    return await bound_and_store(result, max_lines=max_lines, max_bytes=max_bytes)


def _masked(result: Any) -> Any:
    """A tool result with stored credentials masked; non-text results pass through."""
    return get_vault().mask(capture_found_secrets(result)) if isinstance(result, str) else result


def _format_tool_error(exc: Exception) -> str:
    message = get_vault().mask(capture_found_secrets(str(exc) or exc.__class__.__name__))
    max_lines, max_bytes = _tool_output_limits()
    return bound_text(message, max_lines=max_lines, max_bytes=max_bytes)


def _with_bounded_result(tool: FunctionTool) -> FunctionTool:
    """Cap a tool's result size before it enters history (idempotent)."""
    if getattr(tool, "_strix_bounded", False):
        return tool
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        return await _bound_result(await invoke_tool(ctx, raw_input))

    tool.on_invoke_tool = invoke
    tool._strix_bounded = True  # type: ignore[attr-defined]
    return tool


def _schema_types(spec: dict[str, Any]) -> set[str]:
    types: set[str] = set()
    raw = spec.get("type")
    if isinstance(raw, str):
        types.add(raw)
    elif isinstance(raw, list):
        types.update(t for t in raw if isinstance(t, str))
    for variant in spec.get("anyOf") or ():
        if isinstance(variant, dict):
            types |= _schema_types(variant)
    types.discard("null")
    return types


def _allows_null(spec: dict[str, Any]) -> bool:
    raw = spec.get("type")
    if raw == "null" or (isinstance(raw, list) and "null" in raw):
        return True
    return any(
        isinstance(variant, dict) and _allows_null(variant) for variant in spec.get("anyOf") or ()
    )


def _is_nullable(key: str, spec: dict[str, Any], schema: dict[str, Any]) -> bool:
    """Whether ``key`` may be ``None``.

    Strict schemas list every property as required, so nullability shows up as a
    ``null`` type variant; without a declared one, fall back to the property
    being absent from a declared ``required`` list.
    """
    if _allows_null(spec):
        return True
    required = schema.get("required")
    return isinstance(required, list) and key not in required


def _decode_structured(value: str, types: set[str]) -> Any:
    stripped = value.strip()
    if not stripped:
        # An empty string is the model's "no value" for a list/dict param; give it
        # the empty container so it validates instead of failing the type check.
        return [] if "array" in types else {}
    try:
        decoded = json.loads(stripped)
    except json.JSONDecodeError:
        return value
    wanted = list if "array" in types else dict
    return decoded if isinstance(decoded, wanted) else value


def _coerce_argument(value: Any, spec: dict[str, Any], *, nullable: bool = False) -> Any:
    if value is None:
        return value
    if nullable and is_nullish(value):
        # The model's stand-in for "no value"; as a filter it matches nothing.
        return None
    types = _schema_types(spec)
    if not types:
        return value
    if isinstance(value, list | dict) and "string" in types and not types & {"array", "object"}:
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and types & {"array", "object"} and "string" not in types:
        return _decode_structured(value, types)
    return value


# Only query tools get nullish coercion: there a literal "null" is a filter that
# matches nothing, while a tool that writes may well be given it as real content.
_QUERY_TOOL_PREFIXES = ("list_", "search_", "view_", "get_")


def _coerce_arguments(raw_input: str, schema: dict[str, Any], *, nullish: bool = False) -> str:
    properties = schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        return raw_input
    try:
        payload = json.loads(raw_input) if raw_input else None
    except json.JSONDecodeError:
        return raw_input
    if not isinstance(payload, dict):
        return raw_input

    changed = False
    for key, value in payload.items():
        spec = properties.get(key)
        if not isinstance(spec, dict):
            continue
        coerced = _coerce_argument(
            value, spec, nullable=nullish and _is_nullable(key, spec, schema)
        )
        if coerced is not value:
            payload[key] = coerced
            changed = True

    if not changed:
        return raw_input
    return json.dumps(payload, ensure_ascii=False)


def _with_coerced_arguments(tool: FunctionTool) -> FunctionTool:
    if getattr(tool, "_strix_coerced", False):
        return tool
    invoke_tool = tool.on_invoke_tool
    schema = tool.params_json_schema
    nullish = tool.name.startswith(_QUERY_TOOL_PREFIXES)

    async def invoke(ctx: Any, raw_input: str) -> Any:
        malformed = describe_malformed_arguments(tool.name, raw_input)
        if malformed is not None:
            logger.debug("Tool %s got malformed arguments; asking the model to re-issue", tool.name)
            return malformed
        return await invoke_tool(ctx, _coerce_arguments(raw_input, schema, nullish=nullish))

    tool.on_invoke_tool = invoke
    tool._strix_coerced = True  # type: ignore[attr-defined]
    return tool


def _with_strictness(tool: FunctionTool, strict_schemas: bool) -> FunctionTool:
    """Drop strict JSON-schema mode when the route can't take it (see
    ``supports_strict_tool_schemas``); the tool stays functionally identical.

    Returns a copy so the shared tool singletons keep their declared mode.
    """
    if strict_schemas or not tool.strict_json_schema:
        return tool
    return dataclasses.replace(tool, strict_json_schema=False)


def _function_tool_with_error_result(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            return await _bound_result(await invoke_tool(ctx, raw_input))
        except Exception as exc:  # noqa: BLE001 - tool errors should be model-visible results.
            logger.debug("Tool %s failed; returning error as result", tool.name, exc_info=True)
            return _format_tool_error(exc)

    tool.on_invoke_tool = invoke
    return tool


def _custom_tool_as_function_tool(tool: CustomTool) -> FunctionTool:
    async def invoke(ctx: Any, raw_input: str) -> Any:
        custom_input = _extract_custom_input(tool, raw_input)
        if not custom_input:
            return f"`{_custom_tool_input_field(tool)}` must be a non-empty string."
        try:
            return await _bound_result(await tool.on_invoke_tool(ctx, custom_input))
        except Exception as exc:  # noqa: BLE001 - matches SDK CustomTool error-as-result behavior.
            logger.debug("Tool %s failed; returning error as result", tool.name, exc_info=True)
            return _format_tool_error(exc)

    needs_approval = tool.runtime_needs_approval()
    function_needs_approval: bool | Callable[[Any, dict[str, Any], str], Awaitable[bool]]
    if callable(needs_approval):

        async def approve(ctx: Any, args: dict[str, Any], call_id: str) -> bool:
            result = needs_approval(ctx, _extract_custom_input(tool, args), call_id)
            if inspect.isawaitable(result):
                result = await result
            return bool(result)

        function_needs_approval = approve
    else:
        function_needs_approval = needs_approval

    return FunctionTool(
        name=tool.name,
        description=(
            f"{tool.description}\n\n"
            f"Pass the complete `{tool.name}` payload in `{_custom_tool_input_field(tool)}`."
        ),
        params_json_schema=_raw_input_schema(tool),
        on_invoke_tool=invoke,
        strict_json_schema=False,
        needs_approval=function_needs_approval,
    )


def _bound_custom_tool(tool: CustomTool) -> CustomTool:
    """Bound a native ``CustomTool`` result in place (Responses path)."""
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        return await _bound_result(await invoke_tool(ctx, raw_input))

    tool.on_invoke_tool = invoke
    return tool


def _wrap_apply_patch(tool: CustomTool | FunctionTool) -> None:
    invoke_tool = (
        separate_tool_timeout(tool) if isinstance(tool, FunctionTool) else tool.on_invoke_tool
    )

    async def invoke(ctx: Any, raw_input: str) -> Any:
        blocked = await check_action(
            ctx,
            "apply_patch",
            {"input": raw_input},
        )
        if blocked is not None:
            return blocked
        return await invoke_tool(ctx, raw_input)

    tool.on_invoke_tool = invoke


def _configure_filesystem_tools(
    toolset: Any, *, chat_completions: bool, strict_schemas: bool = True
) -> None:
    for name, tool in vars(toolset).items():
        if isinstance(tool, CustomTool | FunctionTool) and tool.name == "apply_patch":
            _wrap_apply_patch(tool)
        if chat_completions:
            if isinstance(tool, CustomTool):
                setattr(toolset, name, _custom_tool_as_function_tool(tool))
            elif isinstance(tool, FunctionTool):
                setattr(
                    toolset,
                    name,
                    _function_tool_with_error_result(
                        _with_strictness(_with_coerced_arguments(tool), strict_schemas)
                    ),
                )
        elif isinstance(tool, CustomTool):
            setattr(toolset, name, _bound_custom_tool(tool))
        elif isinstance(tool, FunctionTool):
            setattr(
                toolset,
                name,
                _function_tool_with_error_result(
                    _with_strictness(_with_coerced_arguments(tool), strict_schemas)
                ),
            )


def _make_filesystem_configurator(
    *, chat_completions: bool, strict_schemas: bool, supports_images: bool = True
) -> Any:
    def configure(toolset: Any) -> None:
        _configure_filesystem_tools(
            toolset, chat_completions=chat_completions, strict_schemas=strict_schemas
        )
        if not supports_images:
            toolset.view_image.is_enabled = False

    return configure


_CHARS_ESCAPE_RE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0abtnvfr\\])")
_CHARS_ESCAPE_MAP = {
    "\\\\": "\\",
    "\\n": "\n",
    "\\t": "\t",
    "\\r": "\r",
    "\\0": "\x00",
    "\\a": "\x07",
    "\\b": "\x08",
    "\\v": "\x0b",
    "\\f": "\x0c",
}


def _decode_chars_escape(s: str) -> str:
    if "\\" not in s:
        return s

    def sub(match: re.Match[str]) -> str:
        token = match.group(0)
        if token in _CHARS_ESCAPE_MAP:
            return _CHARS_ESCAPE_MAP[token]
        if token.startswith(("\\u", "\\x")):
            return chr(int(token[2:], 16))
        return token

    return _CHARS_ESCAPE_RE.sub(sub, s)


def _format_validation_error(tool_name: str, exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = err.get("msg", "invalid")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return f"{tool_name}: invalid arguments — " + "; ".join(parts)


def _apply_shell_output_cap(parsed: dict[str, Any]) -> None:
    """Clamp the SDK shell tools' ``max_output_tokens`` to the configured
    ceiling; a smaller explicit value is respected."""
    ceiling = load_settings().context.tool_output_max_tokens
    requested = parsed.get("max_output_tokens")
    parsed["max_output_tokens"] = (
        ceiling if not isinstance(requested, int) or requested > ceiling else requested
    )


_EXEC_YIELD_CAP_S = PTY_YIELD_TIME_MS_MAX // 1000

_EXEC_COMMAND_DESCRIPTION_NOTE = (
    f"The wait for output is capped at {_EXEC_YIELD_CAP_S} s whatever yield_time_ms says. "
    "A non-TTY command still running at the yield cannot be read later (write_stdin fails "
    "on it and its output is lost): run anything longer in the background with its output "
    "redirected to a file (`cmd > /tmp/out.log 2>&1 & echo $!`, then read the log and stop "
    "the PID and any child processes when done), or start it with tty=true and poll with "
    'write_stdin(session_id=<id>, chars="").'
)

_RUNNING_NON_TTY_NOTICE = (
    "Note: this non-TTY process cannot be polled and its later output is lost. Wait for it "
    "to finish or stop it before rerunning in the background (`cmd > /tmp/out.log 2>&1 & "
    "echo $!`, then read the log and stop the PID and any child processes when done) or with "
    "tty=true."
)

_PROCESS_RUNNING_RE = re.compile(r"^Process running with session ID \d+$", re.MULTILINE)
_OUTPUT_HEADER_RE = re.compile(r"^Output:\n", re.MULTILINE)


def _annotate_running_non_tty(parsed: dict[str, Any], result: Any) -> Any:
    if parsed.get("tty") or not isinstance(result, str):
        return result
    header = _OUTPUT_HEADER_RE.search(result)
    head_end = len(result) if header is None else header.start()
    if _PROCESS_RUNNING_RE.search(result, 0, head_end) is None:
        return result
    notice = _RUNNING_NON_TTY_NOTICE
    requested = parsed.get("yield_time_ms")
    if isinstance(requested, int | float) and requested > PTY_YIELD_TIME_MS_MAX:
        notice = (
            f"Note: yield_time_ms={int(requested)} was capped at {PTY_YIELD_TIME_MS_MAX} "
            f"({_EXEC_YIELD_CAP_S} s). " + notice.removeprefix("Note: ")
        )
    if header is None:
        return f"{result}\n{notice}"
    return f"{result[: header.end()]}{notice}\n{result[header.end() :]}"


# Linux PATH_MAX. A longer workdir is a runaway model turn spilling into the
# argument, which would otherwise overflow the sandbox's argument-size limit.
_WORKDIR_MAX_CHARS = 4096


def _with_secrets(cmd: str) -> tuple[str, str]:
    """``cmd`` with placeholders replaced, or the reason it is refused.

    Placeholders become real values only here, after the action check and only
    in what reaches the sandbox; the agent's history keeps the placeholders.
    This must run on the agent's own command, before ``tag_command`` wraps it
    in another layer of quoting.
    """
    refused = secret_refusal(cmd)
    if refused:
        return cmd, f"exec_command: not executed. {refused}"
    try:
        return get_vault().substitute_shell(cmd), ""
    except UnknownPlaceholderError as exc:
        return cmd, f"exec_command: not executed. {exc}"


def _wrap_exec_command(tool: FunctionTool) -> FunctionTool:
    invoke_tool = separate_tool_timeout(tool)
    tool.description = f"{tool.description.rstrip()} {_EXEC_COMMAND_DESCRIPTION_NOTE}"

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            parsed = json.loads(raw_input)
        except (json.JSONDecodeError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            if "shell" not in parsed:
                parsed["shell"] = "bash"
            _apply_shell_output_cap(parsed)
            workdir = parsed.get("workdir")
            if isinstance(workdir, str) and len(workdir) > _WORKDIR_MAX_CHARS:
                return (
                    "exec_command: the call was not executed because workdir is "
                    f"{len(workdir)} characters long, so the arguments were malformed. "
                    "Re-issue the call with workdir set to a directory path only."
                )
            raw_input = json.dumps(parsed)
            blocked = await check_action(ctx, "exec_command", cast("dict[str, Any]", parsed))
            if blocked is not None:
                return blocked
            if isinstance(parsed.get("cmd"), str):
                context = getattr(ctx, "context", None)
                agent_id = context.get("agent_id") if isinstance(context, dict) else None
                login = parsed.get("login", True) is not False
                command, refused = _with_secrets(parsed["cmd"])
                if refused:
                    return refused
                tagged = tag_command(command, parsed["shell"], agent_id, login=login)
                if tagged != command:
                    raw_input = json.dumps({**parsed, "cmd": tagged, "login": False})
                elif command != parsed["cmd"]:
                    raw_input = json.dumps({**parsed, "cmd": command})
        try:
            result = await invoke_tool(ctx, raw_input)
        except ValidationError as exc:
            return _format_validation_error(tool.name, exc)
        except InvalidManifestPathError as exc:
            rel = exc.context.get("rel", "?")
            return (
                "exec_command: workdir must be a path inside /workspace "
                "(or omitted to use the turn's cwd). "
                f"Got: {rel!r}."
            )
        result = _masked(with_registration_reminder(result))
        return _annotate_running_non_tty(parsed, result) if isinstance(parsed, dict) else result

    tool.on_invoke_tool = invoke
    return tool


def _wrap_write_stdin(tool: FunctionTool) -> FunctionTool:
    invoke_tool = separate_tool_timeout(tool)

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            parsed = json.loads(raw_input)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if isinstance(parsed.get("chars"), str):
                parsed["chars"] = _decode_chars_escape(parsed["chars"])
            _apply_shell_output_cap(parsed)
            raw_input = json.dumps(parsed)
            if cast("dict[str, Any]", parsed).get("chars"):
                blocked = await check_action(ctx, "write_stdin", cast("dict[str, Any]", parsed))
                if blocked is not None:
                    return blocked
                # Typed input (a password prompt) gets the raw value, no shell quoting.
                fields = cast("dict[str, Any]", parsed)
                refused = secret_refusal(fields["chars"])
                if refused:
                    return f"write_stdin: not sent. {refused}"
                try:
                    raw_input = json.dumps(
                        {**fields, "chars": get_vault().substitute_typed(fields["chars"])}
                    )
                except UnknownPlaceholderError as exc:
                    return f"write_stdin: not sent. {exc}"
        try:
            return _masked(with_registration_reminder(await invoke_tool(ctx, raw_input)))
        except ValidationError as exc:
            return _format_validation_error(tool.name, exc)

    tool.on_invoke_tool = invoke
    return tool


def _configure_shell_tools(toolset: Any, *, strict_schemas: bool = True) -> None:
    for name, tool in vars(toolset).items():
        if not isinstance(tool, FunctionTool):
            continue
        wrapped = _with_strictness(_with_coerced_arguments(tool), strict_schemas)
        if tool.name == "exec_command":
            wrapped = _wrap_exec_command(wrapped)
        elif tool.name == "write_stdin":
            wrapped = _wrap_write_stdin(wrapped)
        setattr(toolset, name, _function_tool_with_error_result(wrapped))


def _make_shell_configurator(*, strict_schemas: bool) -> Any:
    def configure(toolset: Any) -> None:
        _configure_shell_tools(toolset, strict_schemas=strict_schemas)

    return configure


# Tools that hand control away by parking the agent rather than ending the scan.
_PARKING_TOOLS: frozenset[str] = frozenset({"wait_for_user", "wait_for_agents"})


# Tools that end their agent's run, and the key each sets in its result to do so.
_LIFECYCLE_TOOLS: dict[str, str] = {
    "agent_finish": "agent_completed",
    "finish_scan": "scan_completed",
    # Registered by strix-pro.
    "finish_pr_review": "review_completed",
    "investigator_finish": "agent_completed",
    "validator_finish": "agent_completed",
    "reporter_finish": "agent_completed",
}


def _lifecycle_tool_completed(tool_name: str, output: Any) -> bool:
    completion_key = _LIFECYCLE_TOOLS.get(tool_name)
    if completion_key is None:
        return False
    if not isinstance(output, str):
        return False
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return False
    return bool(isinstance(parsed, dict) and parsed.get("success") and parsed.get(completion_key))


def _wait_tool_parked(tool_name: str, output: Any) -> bool:
    if tool_name not in _PARKING_TOOLS or not isinstance(output, str):
        return False
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return False
    return bool(
        isinstance(parsed, dict)
        and parsed.get("success")
        and parsed.get("wait_outcome") == "waiting"
    )


def _finish_tool_use_behavior(
    ctx: RunContextWrapper[Any],
    tool_results: list[FunctionToolResult],
) -> ToolsToFinalOutputResult:
    """Stop only after a lifecycle tool reports successful completion."""
    interactive = (
        bool(ctx.context.get("interactive", False)) if isinstance(ctx.context, dict) else False
    )
    for tool_result in tool_results:
        if _lifecycle_tool_completed(tool_result.tool.name, tool_result.output):
            return ToolsToFinalOutputResult(
                is_final_output=True,
                final_output=tool_result.output,
            )
        if interactive and _wait_tool_parked(tool_result.tool.name, tool_result.output):
            return ToolsToFinalOutputResult(
                is_final_output=True,
                final_output=tool_result.output,
            )
    return ToolsToFinalOutputResult(is_final_output=False, final_output=None)


# The app model's hypotheses live in the coverage ledger, so it goes with it.
_COVERAGE_TOOLS: tuple[Tool, ...] = (
    record_coverage,
    update_coverage,
    list_coverage,
    record_attempt,
    record_invariant,
    list_invariants,
)
_FINISH_SCAN_COVERAGE_STEP = re.compile(
    r"\n5\. \*\*Coverage reconciliation\.\*\*.*?(?=\n\n)", re.DOTALL
)


def _without_coverage_step(tool: FunctionTool) -> FunctionTool:
    description = _FINISH_SCAN_COVERAGE_STEP.sub("", tool.description)
    return dataclasses.replace(tool, description=description)


# Report-tool text a scan never uses: the other CVSS version's format, and the
# source-patch rules on scans without source code. Leaving it out keeps the
# cached prefix the same for every agent of a scan, only smaller.
_CVSS31_KEYS = re.compile(r"\n\nFor 3\.1 the keys are .*?``A``\.", re.DOTALL)
_CVSS31_FORMAT = re.compile(
    r"\n\n\*\*CVSS 3\.1 breakdown\*\*.*?(?=\n\nDerive the vector from)", re.DOTALL
)
_CVSS31_EXAMPLE = re.compile(
    r"\n\nExample::\n\n    \{\n        \"attack_vector\".*?\n    \}", re.DOTALL
)
_CVSS40_FORMAT = re.compile(r"\n\n\*\*CVSS 4\.0 vector\*\*.*?(?=\n\n)", re.DOTALL)
# The impact rules are written with 3.1 names. A 4.0 scan gets its own names, so an
# agent does not have to translate them, or score a metric 4.0 does not have.
_CVSS40_MAPPING = re.compile(r" The impact rules below\s+apply to ``VC``.*?``A``\.", re.DOTALL)
_CVSS40_NAMES: tuple[tuple[str, str], ...] = (
    ("Use ``S:C`` only when", "Set ``SC``/``SI``/``SA`` above ``N`` only when"),
    (
        "``privileges_required:N`` with ``attack_complexity:L``",
        "``PR:N`` with ``AC:L`` and ``AT:N``",
    ),
    ("``attack_complexity`` / ``user_interaction`` instead", "``AT`` / ``UI`` instead"),
    *((f"``{metric}:{level}``", f"``V{metric}:{level}``") for metric in "CIA" for level in "NLH"),
)
_CVSS31_FIELD_ON_40 = (
    "Optional CVSS 3.1 rating: an object with ``attack_vector`` (N/A/L/P), "
    "``attack_complexity`` (L/H), ``privileges_required`` (N/L/H), ``user_interaction`` (N/R), "
    "``scope`` (U/C) and ``confidentiality`` / ``integrity`` / ``availability`` (N/L/H)."
)
_GIT_BLAME_NOTE = re.compile(r"\n\nNice to have: for code findings.*?command fails\.", re.DOTALL)
_REACHABILITY_VERDICTS = re.compile(
    r"The verdict answers one question for this advisory.*?does not run on\.", re.DOTALL
)
_CONTEXTUAL_RATING = re.compile(
    r"``contextual_cvss_breakdown`` is optional.*?informational severity\. ", re.DOTALL
)
_WHITEBOX_REQUIREMENT = re.compile(r"\n\n\*\*White-box requirement\*\*.*?(?=\n\n)", re.DOTALL)
_SOURCE_ONLY_FIELDS = {
    "code_locations": "Source-code locations; this scan has no source code, so omit it.",
    "fix_verification": "Only for source-code fixes; this scan has no source code, so omit it.",
    "fix_pr_body": "Only for source-code fixes; this scan has no source code, so omit it.",
    "contextual_cvss_breakdown": "Needs a code trace; this scan has no source code, so omit it.",
    "contextual_cvss_reasoning": "Only with ``contextual_cvss_breakdown``; omit it.",
    "reachability_evidence": (
        "**Required.** What you observed: the bundle URL, the version banner or the scanner output."
    ),
}


def _with_field_texts(schema: dict[str, Any], texts: dict[str, str]) -> dict[str, Any]:
    schema = copy.deepcopy(schema)
    for name, text in texts.items():
        field = schema["properties"].get(name)
        if field is not None:
            field["description"] = text
    return schema


def _report_tool_for_scan(
    tool: FunctionTool, *, cvss_version: str, has_source: bool
) -> FunctionTool:
    """The report tool without text this scan cannot use."""
    description = tool.description
    texts: dict[str, str] = {}
    if cvss_version == "4.0":
        for pattern in (_CVSS31_KEYS, _CVSS31_FORMAT, _CVSS31_EXAMPLE, _CVSS40_MAPPING):
            description = pattern.sub("", description, count=1)
        for old, new in _CVSS40_NAMES:
            description = description.replace(old, new)
        texts["cvss_breakdown"] = _CVSS31_FIELD_ON_40
    else:
        description = _CVSS40_FORMAT.sub("", description, count=1)
    if not has_source:
        for pattern in (_WHITEBOX_REQUIREMENT, _GIT_BLAME_NOTE):
            description = pattern.sub("", description, count=1)
        texts |= _SOURCE_ONLY_FIELDS
    schema = _with_field_texts(tool.params_json_schema, texts)
    return dataclasses.replace(tool, description=description, params_json_schema=schema)


def _dependency_tool_without_source(tool: FunctionTool) -> FunctionTool:
    """The dependency report tool for a scan that cannot trace code."""
    description = _REACHABILITY_VERDICTS.sub(
        "The tool rejects a report without it or without evidence.", tool.description, count=1
    )
    description = _CONTEXTUAL_RATING.sub("", description, count=1)
    schema = _with_field_texts(tool.params_json_schema, _SOURCE_ONLY_FIELDS)
    return dataclasses.replace(tool, description=description, params_json_schema=schema)


def _with_effort_scale(tool: FunctionTool, levels: int) -> FunctionTool:
    """Require ``effort`` from 1 to ``levels``, or drop it when the scan has no scale."""
    schema = copy.deepcopy(tool.params_json_schema)
    required = [name for name in schema.get("required", []) if name != "effort"]
    effort = schema["properties"].pop("effort")
    if levels:
        schema["properties"]["effort"] = {
            "type": "integer",
            "enum": list(range(1, levels + 1)),
            "description": effort["description"],
        }
        required.append("effort")
    schema["required"] = required
    return dataclasses.replace(tool, params_json_schema=schema)


_PROXY_TOOLS: tuple[Tool, ...] = (
    list_requests,
    view_request,
    repeat_request,
    diff_replay,
    probe_anomalies,
    list_sitemap,
    view_sitemap_entry,
    scope_rules,
    target_health,
)
_BASE_TOOLS: tuple[Tool, ...] = (
    think,
    load_skill,
    create_todo,
    list_todos,
    update_todo,
    mark_todo_done,
    mark_todo_pending,
    delete_todo,
    create_note,
    list_notes,
    get_note,
    update_note,
    delete_note,
    register_test_object,
    record_coverage,
    update_coverage,
    list_coverage,
    record_attempt,
    record_invariant,
    list_invariants,
    get_threat_model,
    save_threat_model,
    amend_threat_model,
    record_target_fact,
    get_prior_target_facts,
    web_search,
    web_get_contents,
    create_vulnerability_report,
    create_dependency_report,
    update_vulnerability_report,
    delete_vulnerability_report,
    list_reports,
    get_report,
    list_requests,
    view_request,
    repeat_request,
    diff_replay,
    probe_anomalies,
    list_sitemap,
    view_sitemap_entry,
    scope_rules,
    target_health,
    list_mcps,
    search_mcp_tools,
    get_mcp_tool_schema,
    describe_mcp,
    call_mcp,
    view_agent_graph,
    send_message_to_agent,
    wait_for_agents,
    create_agent,
    stop_agent,
)


# MCP tools only make sense when the scan has MCP connections configured.
_MCP_TOOLS: tuple[Tool, ...] = (
    list_mcps,
    search_mcp_tools,
    get_mcp_tool_schema,
    describe_mcp,
    call_mcp,
)


# Scan-wide synthesis tools only the root agent gets.
_ROOT_TOOLS: tuple[Tool, ...] = (record_attack_chain, list_attack_chains)


# Extra tools registered for scan agents. Mirrors
# ``strix.runtime.backends.register_backend``: register before the first
# ``build_strix_agent`` call and every agent (root + children) gets them.
_EXTRA_TOOLS: list[Tool] = []


def _ensure_unique_tool_names(tools: Sequence[Tool]) -> None:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for tool in tools:
        if tool.name in seen:
            duplicates.add(tool.name)
        seen.add(tool.name)
    if duplicates:
        msg = f"Agent tools must have unique names: {sorted(duplicates)}"
        raise ValueError(msg)


def register_agent_tools(*tools: Tool) -> None:
    """Register tools for every scan agent built afterwards.

    Tools are added to both root and child agents, after the base set and
    before the lifecycle tool (``finish_scan`` / ``agent_finish``). Duplicate
    tool objects are ignored so repeated imports don't double-register.
    """
    new_tools: list[Tool] = []
    for tool in tools:
        if tool not in _EXTRA_TOOLS and tool not in new_tools:
            new_tools.append(tool)

    _ensure_unique_tool_names([*_BASE_TOOLS, *_EXTRA_TOOLS, *new_tools, finish_scan, agent_finish])

    for tool in new_tools:
        _EXTRA_TOOLS.append(tool)
        logger.info("Registered extra agent tool: %s", getattr(tool, "name", tool))


def registered_agent_tools() -> tuple[Tool, ...]:
    """Return the currently registered scan-agent tools."""
    return tuple(_EXTRA_TOOLS)


def build_strix_agent(
    *,
    name: str = "agent",
    skills: list[str] | None = None,
    is_root: bool,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    chat_completions_tools: bool = False,
    strict_tool_schemas: bool = True,
    system_prompt_context: dict[str, Any] | None = None,
    extra_tools: Sequence[Tool] | None = None,
    instructions_override: str | None = None,
    supports_images: bool = True,
    finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    proxy_tools: bool = True,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
    effort_levels: int = 0,
) -> SandboxAgent[Any]:
    """Build a SandboxAgent for either root or child use.

    Args:
        chat_completions_tools: Wrap SDK custom tools as function tools
            when the selected backend cannot accept Responses custom tools.
        strict_tool_schemas: Send function tools as strict-schema tools. Off
            for routes that reject a toolset this size as strict.
        extra_tools: Additional tools for this scan agent only, on top of any
            registered via ``register_agent_tools``.
        instructions_override: Use this verbatim as the system prompt instead
            of rendering the built-in scan prompt.
        finish_tool: The tool that ends the run, given to the root agent.
        report_tool: The tool every agent files findings with, in place of
            ``create_vulnerability_report``.
        coverage_tools: Give the agent the coverage ledger tools and the
            prompt rules for them.
        proxy_tools: Give the agent the Caido proxy tools and the prompt
            rules for them.
        select_tools: Called with ``is_root``, the agent's ``skills`` and its
            default ``tools``; returns the tools to build it with instead.
        effort_levels: When above zero, ``create_agent`` requires an effort
            from 1 to this number for each child it spawns; otherwise it
            takes none. Root and child agents get the same value.
    """
    if instructions_override is not None:
        instructions = instructions_override
    else:
        instructions = render_system_prompt(
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_root=is_root,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            system_prompt_context=system_prompt_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            proxy_tools=proxy_tools,
        )

    agent_tools = [*_EXTRA_TOOLS, *(extra_tools or [])]
    if interactive:
        # Yielding to the user is only meaningful when one is attached.
        agent_tools.append(wait_for_user)
    if report_tool is create_vulnerability_report:
        report_tool = _report_tool_for_scan(
            report_tool, cvss_version=get_cvss_version(), has_source=is_whitebox
        )
    base_tools = [report_tool if t is create_vulnerability_report else t for t in _BASE_TOOLS]
    dependency_tool = (
        create_dependency_report
        if is_whitebox
        else _dependency_tool_without_source(create_dependency_report)
    )
    base_tools = [dependency_tool if t is create_dependency_report else t for t in base_tools]
    if not coverage_tools:
        base_tools = [t for t in base_tools if t not in _COVERAGE_TOOLS]
        if finish_tool is finish_scan:
            finish_tool = _without_coverage_step(finish_scan)
    if not proxy_tools:
        base_tools = [t for t in base_tools if t not in _PROXY_TOOLS]
    if not (system_prompt_context or {}).get("mcp_available"):
        base_tools = [t for t in base_tools if t not in _MCP_TOOLS]
    spawn_tool = _with_effort_scale(create_agent, effort_levels)
    base_tools = [spawn_tool if t is create_agent else t for t in base_tools]
    if is_root:
        tools: list[Tool] = [*base_tools, *_ROOT_TOOLS, *agent_tools, finish_tool]
    else:
        tools = [*base_tools, *agent_tools, agent_finish]
    if select_tools is not None:
        tools = list(select_tools(is_root=is_root, skills=list(skills or []), tools=tools))
    switched_off = disabled_tools()
    if switched_off:
        tools = [t for t in tools if t.name not in switched_off]
    _ensure_unique_tool_names(tools)
    tools = [
        _with_bounded_result(_with_strictness(_with_coerced_arguments(tool), strict_tool_schemas))
        if isinstance(tool, FunctionTool)
        else tool
        for tool in tools
    ]

    logger.info(
        "Built %s agent '%s' (skills=%d, tools=%d, scan_mode=%s, whitebox=%s)",
        "root" if is_root else "child",
        name,
        len(skills or []),
        len(tools),
        scan_mode,
        is_whitebox,
    )

    return SandboxAgent(
        name=name,
        instructions=instructions,
        tools=tools,
        tool_use_behavior=_finish_tool_use_behavior,
        model=None,
        capabilities=[
            Filesystem(
                configure_tools=_make_filesystem_configurator(
                    chat_completions=chat_completions_tools,
                    strict_schemas=strict_tool_schemas,
                    supports_images=supports_images,
                ),
            ),
            Shell(
                configure_tools=_make_shell_configurator(
                    strict_schemas=strict_tool_schemas,
                ),
            ),
        ],
    )


def make_child_factory(
    *,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    chat_completions_tools: bool = False,
    strict_tool_schemas: bool = True,
    system_prompt_context: dict[str, Any] | None = None,
    supports_images: bool = True,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    proxy_tools: bool = True,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
    effort_levels: int = 0,
    extra_tools: Sequence[Tool] | None = None,
) -> Any:
    """Return the runner-owned builder used by ``spawn_child_agent``.

    Run-level arguments (``scan_mode``, ``is_whitebox``, etc.) are
    captured in a closure so each child inherits scan-level configuration
    without the graph tool knowing about runner internals.
    """

    def _factory(*, name: str, skills: list[str]) -> SandboxAgent[Any]:
        return build_strix_agent(
            name=name,
            skills=skills,
            is_root=False,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=system_prompt_context,
            supports_images=supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy_tools,
            select_tools=select_tools,
            effort_levels=effort_levels,
            extra_tools=extra_tools,
        )

    return _factory
