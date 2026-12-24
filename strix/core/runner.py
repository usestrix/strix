# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Top-level Strix scan runner."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import functools
import inspect
import io
import json
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunConfig
from agents.sandbox import SandboxRunConfig
from openai import RateLimitError

from strix.agents.factory import build_strix_agent, make_child_factory
from strix.agents.prompt import render_scope_prompt, render_system_prompt
from strix.config import codex, load_settings
from strix.config.models import (
    StrixProvider,
    check_same_provider,
    configure_sdk_api_route,
    configure_sdk_model_defaults,
    model_supports_images,
    provider_for_model,
    resolve_effort_models,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from strix.config.settings import DEFAULT_MAX_TURNS, ActionApprovalSettings
from strix.core.action_approvals import (
    ActionApprovalGuard,
    ApprovalEventSink,
    build_execution_facts,
)
from strix.core.agents import AgentCoordinator, BudgetPolicy
from strix.core.checks import FixedChecks, fixed_checks_wanted, set_current_checks, source
from strix.core.checks.fresh_rules import fetch_fresh_rules
from strix.core.checks.levels import TOPICS, resolve
from strix.core.execution import (
    respawn_subagents,
    run_agent_loop,
)
from strix.core.execution import (
    spawn_child_agent as start_child_agent,
)
from strix.core.hooks import (
    LLM_MODEL_KEY,
    SUBAGENT_TURN_LIMITS_KEY,
    BudgetExceededError,
    ReportUsageHooks,
    recomputed_budget_flags,
)
from strix.core.inputs import (
    build_root_task,
    build_scan_targets,
    build_scope_context,
    make_model_settings,
)
from strix.core.nuclei_config import configure_nuclei
from strix.core.paths import create_run_dir, run_dir_for, runtime_state_dir
from strix.core.scope_policy import ScopePolicy, scan_scope, set_scan_scope
from strix.core.sessions import open_agent_session
from strix.core.traffic import scan_rate_limit, set_scan_rate_limit
from strix.report.cvss_rating import set_cvss_version
from strix.report.state import get_global_report_state
from strix.runtime import scope_warden, session_manager
from strix.telemetry import set_scan_phase
from strix.telemetry.logging import set_scan_id, setup_scan_logging
from strix.tools.finish.tool import finish_scan
from strix.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    configure_spill_writer,
)
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from agents.memory import SQLiteSession
    from agents.result import RunResultBase
    from agents.tool import Tool

    from strix.core.checks.fresh_rules import FreshRules
    from strix.runtime.status import StatusSink
    from strix.tools.mcp import (
        McpConnectionRequest,
        McpRegistry,
    )


logger = logging.getLogger(__name__)

_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS = 30.0
# How long the root agent waits for the first results of the fixed checks. The rest follows
# as a message.
FIRST_RESULTS_SECONDS = 45.0

StreamEventSink = Callable[[str, Any], None]

# Receives the run's MCP connection roster as a list of non-secret status dicts
# ({"name", "provider", "tool_count", "dead", "state"}), once when the connections
# are registered and again on lifecycle transitions. An interface
# can persist it, render it, or forward it on as connection status. Kept as a
# snapshot of the whole roster (not a per-
# connection delta) so every call carries a consistent, current picture.
McpStatusSink = Callable[[list[dict[str, Any]]], None]


def has_source_targets(targets: list[dict[str, Any]]) -> bool:
    """Whether the scan has source code: a local directory or a cloned repository."""
    return any(t.get("type") in {"local_code", "repository"} for t in targets)


def _mcp_roster_payload(registry: McpRegistry) -> list[dict[str, Any]]:
    """The run's MCP roster as non-secret lifecycle status dicts."""
    return [
        {
            "name": status.name,
            "provider": status.provider,
            "tool_count": status.tool_count,
            "dead": status.dead,
            "state": status.state,
        }
        for status in registry.statuses()
    ]


def _mcp_prompt_roster(registry: McpRegistry) -> list[dict[str, Any]]:
    """The MCP roster rendered in agent prompts, with only verified counts."""
    return [
        {
            "name": summary.name,
            "purpose": summary.purpose,
            "tool_count": summary.tool_count if summary.state == "catalog_ready" else None,
            "state": summary.state,
        }
        for summary in registry.summaries()
    ]


def _record_mcp_connections(connection_names: list[str]) -> None:
    """Record which MCP servers this run configured, for the interfaces.

    A server's tools are offered to the model under a name built from the
    connection name and the tool's own name, which cannot be split back apart, so
    the TUI and the run viewer need the names to match a tool call against before
    they can show which server it went out to. Kept on the run record because the
    viewer reads a finished run from disk.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connections(connection_names)


def _note_exit_reason(reason: str) -> None:
    """Record why the scan stopped so the end-of-scan beacon reports it."""
    report_state = get_global_report_state()
    if report_state is not None and report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = reason


def _persist_mcp_status(roster: list[dict[str, Any]]) -> None:
    """Write the run's non-secret MCP connection status roster to run.json.

    The viewer rebuilds its display by re-reading the run's files from disk, so
    it cannot see the in-memory ``mcp_status_sink`` the TUI consumes. Persisting
    the same non-secret roster (name / provider / tool_count / dead) gives the
    viewer a source it can poll. Runs regardless of whether an interface sink is
    attached, so the standalone / non-TUI CLI path records health too.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connection_status(roster)


def _merge_root_prompt_context(
    scope_context: dict[str, Any],
    extra_system_prompt_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not extra_system_prompt_context:
        return scope_context
    reserved_keys = scope_context.keys() & extra_system_prompt_context.keys()
    if reserved_keys:
        raise ValueError(
            "extra_system_prompt_context cannot override built-in scope keys: "
            f"{sorted(reserved_keys)}",
        )
    return {**scope_context, **extra_system_prompt_context}


def _compose_root_instructions_override(
    root_instructions_override: str | None,
    *,
    skills: list[str],
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    interactive: bool,
    parallel_tool_calls: bool,
    system_prompt_context: dict[str, Any],
    supports_images: bool,
    report_tool: str,
    coverage_tools: bool,
    proxy_tools: bool,
    replace_scan_prompt: bool = False,
) -> str | None:
    if root_instructions_override is None:
        return None
    if replace_scan_prompt:
        return f"{root_instructions_override}\n\n{render_scope_prompt(system_prompt_context)}"

    base_instructions = render_system_prompt(
        skills=skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_root=True,
        is_diff_scoped=is_diff_scoped,
        interactive=interactive,
        parallel_tool_calls=parallel_tool_calls,
        system_prompt_context=system_prompt_context,
        include_scope=False,
        supports_images=supports_images,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
        proxy_tools=proxy_tools,
    )
    return (
        f"{base_instructions}\n\n"
        "<root_scan_instructions_override>\n"
        "The following root scan instructions describe the task configuration.\n\n"
        f"{root_instructions_override}\n"
        "</root_scan_instructions_override>\n\n"
        f"{render_scope_prompt(system_prompt_context)}"
    )


def _with_builtin_helpers(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    fresh_rules: FreshRules | None = None,
) -> list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None]:
    """Add the helpers every scan gets (OAST, race, fixed checks) to ``extra_files``."""
    from strix.core.checks.port_probe import port_probe_files
    from strix.core.checks.probe import probe_sandbox_files
    from strix.core.checks.source_probe import source_probe_files
    from strix.core.oast import oast_sandbox_files
    from strix.core.race import race_sandbox_files

    helpers = [*oast_sandbox_files(), *race_sandbox_files(), *probe_sandbox_files()]
    helpers += [*source_probe_files(), *port_probe_files()]
    if fresh_rules is not None:
        helpers += fresh_rules.sandbox_files()
    if not inspect.isawaitable(extra_files):
        return [*(extra_files or []), *helpers]

    pending = extra_files

    async def _merged() -> list[dict[str, Any]] | None:
        return [*((await pending) or []), *helpers]

    return _merged()


async def _send_check_results(coordinator: AgentCoordinator, root_id: str, text: str) -> None:
    await coordinator.send(
        root_id,
        {"from": "amberowl", "type": "information", "priority": "normal", "content": text},
        interrupt=False,
    )


def _configure_retest(scan_config: dict[str, Any], state_dir: Path) -> list[Tool]:
    """Start the re-test ledger and return the tools a re-test run adds.

    Always resets the ledger, so a run that is not a re-test never sees
    verdicts left over from an earlier run in the same process.
    """
    from strix.core.retest import as_list, as_mapping
    from strix.tools.retest.tools import configure_retest_ledger, record_retest_result

    retest = as_mapping(scan_config.get("retest")) or {}
    entries = (as_mapping(raw) or {} for raw in as_list(retest.get("findings")))
    ids = [str(entry["id"]) for entry in entries if entry.get("id")]
    if not ids:
        configure_retest_ledger(None, [])
        return []
    configure_retest_ledger(state_dir, ids)
    return [record_retest_result]


def _effort_model(models: Sequence[str], effort: int | None) -> str:
    """The model at ``effort``, counted from 1. A single model takes any effort."""
    if len(models) == 1:
        return models[0]
    if effort is None or effort not in range(1, len(models) + 1):
        raise ValueError(f"effort must be a whole number from 1 to {len(models)}")
    return models[effort - 1]


async def _record_scope_blocks() -> None:
    """Put the connections the hard-scope warden refused into run.json."""
    scope = scan_scope()
    report_state = get_global_report_state()
    if scope is None or report_state is None:
        return
    blocked = await asyncio.to_thread(scope_warden.active_blocked)
    report_state.record_scope({**scope.to_config(), "blocked": blocked})


def _subagent_model(models: Sequence[str], model: str) -> str:
    if model not in models:
        raise ValueError(f"{model} is not in subagent_models")
    return model


async def run_strix_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    action_approvals: ActionApprovalSettings | None = None,
    approval_event_sink: ApprovalEventSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    proxy: bool = True,
    proxy_upstream: str | None = None,
    subagent_turn_limits: Mapping[str, int] | None = None,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
    subagent_models: Sequence[str] = (),
) -> RunResultBase | None:
    """Run or resume one Strix scan against a sandbox.

    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``replace_root_scan_prompt=True`` makes it the root's whole prompt, followed
    by the scope, instead of adding it to the rendered scan prompt.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`strix.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``budget_policy`` decides what happens when the LLM spend reaches
    ``max_budget_usd``: ``"stop"`` warns the agents as the limit approaches and
    ends the scan at it; ``"pause"`` tells the agents nothing and parks every
    agent before its next LLM call until the caller resumes the scan through
    ``coordinator.resume_budget()`` (optionally with a higher limit) or cancels
    it. ``coordinator.pause_budget()`` parks a running scan the same way.
    When the LLM provider rejects a call because the account is out of quota or
    credits, the scan pauses under either policy: every agent parks with its
    session intact and ``coordinator.pause_reason`` is set. It stays paused until
    ``coordinator.resume_budget()``, a user message in interactive mode, or a
    restart with ``--resume``.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.strix/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    ``action_approvals`` overrides action approval settings for this scan.
    ``approval_event_sink`` receives checked, requested, resolved, and automatic
    block events. Resolve pending IDs through ``coordinator.action_approvals``.
    ``root_finish_tool`` is the tool the root agent ends the run with.
    ``report_tool`` is the tool every agent files findings with, in place of
    ``create_vulnerability_report``.
    ``coverage_tools=False`` drops the coverage ledger tools and their prompt
    rules from every agent.
    ``STRIX_EFFORT_LLMS`` lists sub-agent models on the same provider from
    lowest to highest effort. Any agent that spawns a
    sub-agent, the root or a sub-agent itself, gives it an effort from 1 to the
    length of the list, without seeing the models, and the sub-agent runs on the
    model at that position. With one model every sub-agent runs on it and no
    agent is asked, which is how to run the root on ``model`` and every
    sub-agent on another model.
    ``subagent_turn_limits`` maps a skill name to a soft turn limit for sub-agents
    spawned with that skill (the largest applies). Agents are warned 10 turns
    before it and reminded past it, but never stopped.
    ``select_tools`` picks each agent's tools; see ``build_strix_agent``.
    ``subagent_models`` are models a sub-agent can be started on by name: pass
    ``model`` to the ``spawn_child_agent`` in agent context. It replaces the
    model picked by effort. No agent sees them or is asked to choose one.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    if scan_id is None:
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"

    run_dir = run_dir_for(scan_id)
    create_run_dir(run_dir)
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    teardown_logging = setup_scan_logging(run_dir)
    set_scan_id(scan_id)

    agents_path = state_dir / "agents.json"
    agents_db = state_dir / "agents.db"
    is_resume = agents_path.exists()

    logger.info(
        "%s scan %s (image=%s, max_turns=%d, interactive=%s, run_dir=%s)",
        "Resuming" if is_resume else "Starting",
        scan_id,
        image,
        max_turns,
        interactive,
        run_dir,
    )

    settings = load_settings()
    configure_sdk_model_defaults(settings)
    resolved_model = (model or settings.llm.model or "").strip()
    if not resolved_model:
        raise RuntimeError(
            "No LLM model configured. Set STRIX_LLM env or pass model= to run_strix_scan().",
        )
    if resolved_model != (settings.llm.model or "").strip() and not codex.subscription_model(
        resolved_model
    ):
        configure_sdk_api_route(resolved_model, settings)
    logger.info("LLM model resolved: %s", resolved_model)
    chat_completions_tools = uses_chat_completions_tool_schema(resolved_model, settings)
    strict_tool_schemas = supports_strict_tool_schemas(resolved_model, settings.llm.api_base)
    if not strict_tool_schemas:
        logger.info("Sending non-strict tool schemas: %s caps strict tools", resolved_model)
    supports_images = model_supports_images(resolved_model)
    if not supports_images:
        logger.info("Leaving out image tools: %s does not accept images", resolved_model)
    resolved_effort_models = resolve_effort_models(resolved_model, settings)
    if resolved_effort_models:
        logger.info("Sub-agent effort models, lowest first: %s", resolved_effort_models)
    # One model leaves an agent nothing to choose: every sub-agent runs on it.
    effort_levels = len(resolved_effort_models) if len(resolved_effort_models) > 1 else 0
    check_same_provider(subagent_models, resolved_model, settings, setting="subagent_models")

    if budget_policy not in ("stop", "pause"):
        raise ValueError(f"unknown budget_policy: {budget_policy!r}")
    if coordinator is None:
        coordinator = AgentCoordinator()
    coordinator.action_approvals = ActionApprovalGuard(
        action_approvals if action_approvals is not None else settings.action_approvals,
        event_sink=approval_event_sink,
        default_model=resolved_model,
    )
    approval_settings = coordinator.action_approvals.settings
    if approval_settings.enabled and approval_settings.mode == "ask" and not interactive:
        logger.warning(
            "Action approvals are in ask mode but this scan is non-interactive; "
            "approvals will be decided by the timeout policy (%s).",
            approval_settings.on_timeout,
        )
    coordinator.set_snapshot_path(agents_path)
    coordinator.set_budget_policy(budget_policy)
    coordinator.root_finish_tool = root_finish_tool.name

    from strix.tools.app_model.tools import hydrate_app_model
    from strix.tools.attack_chains.tools import hydrate_attack_chains
    from strix.tools.coverage.baseline import seed_baseline_coverage, web_targets
    from strix.tools.coverage.tools import hydrate_coverage_from_disk
    from strix.tools.diff_replay.tools import hydrate_authz_matrix
    from strix.tools.notes.tools import hydrate_notes_from_disk
    from strix.tools.probe_anomalies.tools import hydrate_anomalies
    from strix.tools.target_facts.tools import hydrate_target_facts
    from strix.tools.test_objects.tools import (
        hydrate_test_objects_from_disk,
        seed_auth_profile_accounts,
        seed_provisioned_accounts,
    )
    from strix.tools.threat_model.tools import hydrate_threat_models_from_disk
    from strix.tools.todo.tools import hydrate_todos_from_disk

    hydrate_todos_from_disk(state_dir)
    hydrate_notes_from_disk(state_dir)
    hydrate_test_objects_from_disk(state_dir)
    seed_provisioned_accounts(str(scan_config.get("user_instructions") or ""))
    seed_auth_profile_accounts(scan_config.get("auth_profiles"))
    hydrate_coverage_from_disk(state_dir)
    set_cvss_version(scan_config.get("cvss_version"))
    diff_scope_config = scan_config.get("diff_scope")
    # In a re-test they compare and leave no coverage rows.
    has_check_rows = fixed_checks_wanted(scan_config) and not scan_config.get("retest")
    levels = resolve(
        str(scan_config.get("scan_mode") or "deep"),
        scan_config.get("check_levels"),
        all_ports=bool(scan_config.get("all_ports")),
    )
    if coverage_tools:
        seed_baseline_coverage(
            scan_config.get("targets"),
            levels[TOPICS],
            diff_scoped=bool(
                isinstance(diff_scope_config, dict) and diff_scope_config.get("active")
            ),
            fixed_checks=has_check_rows,
            paths_checked=has_check_rows and levels["paths"] != "off",
        )
    hydrate_threat_models_from_disk(state_dir)
    hydrate_attack_chains(state_dir)
    hydrate_authz_matrix(state_dir)
    hydrate_anomalies(state_dir)
    hydrate_app_model(state_dir)
    hydrate_target_facts(state_dir)
    retest_tools = _configure_retest(scan_config, state_dir)

    root_id: str | None = None
    if is_resume:
        try:
            snap = json.loads(agents_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json is unreadable: {exc}",
            ) from exc
        if not agents_db.exists():
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: missing SDK session database at {agents_db}",
            )
        await coordinator.restore(snap)
        await coordinator.clear_restored_provider_pause()
        report_state = get_global_report_state()
        if report_state is not None:
            budget_stopped, reserve_stopped = recomputed_budget_flags(
                report_state.get_total_llm_cost(),
                max_budget_usd,
                interactive=interactive,
                budget_policy=budget_policy,
            )
            # Under the pause policy the hooks re-park at the first call if the
            # spend is still at the limit, so a restored pause flag would only
            # hold agents back after the limit was raised.
            await coordinator.reset_budget_stops(
                budget_stopped=budget_stopped,
                reserve_stopped=reserve_stopped,
                budget_paused=(
                    interactive and budget_policy != "pause" and coordinator.budget_paused
                ),
            )
        for aid, parent in coordinator.parent_of.items():
            if parent is None:
                root_id = aid
                break
        if root_id is None:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json has no root agent (parent=None)",
            )
        logger.info(
            "Resume: restored coordinator with %d agent(s); root=%s",
            len(coordinator.statuses),
            root_id,
        )
    else:
        root_id = uuid.uuid4().hex[:8]

    # The hard scope must be known before the sandbox exists: the network
    # warden locks it down as part of bring-up.
    scope = ScopePolicy.from_config(scan_config.get("hard_scope"))
    if scope is not None:
        if proxy_upstream:
            raise RuntimeError(
                "--hard-scope cannot run with an upstream proxy: everything would leave "
                "through that proxy's address"
            )
        backend_name = load_settings().runtime.backend
        if backend_name != "docker":
            raise RuntimeError(f"--hard-scope needs the docker runtime, not {backend_name!r}")
    set_scan_scope(scope)
    report_state = get_global_report_state()
    if scope is not None and report_state is not None:
        report_state.record_scope(scope.to_config())

    fresh_rules = None
    wanted = scan_config.get("fresh_rules") and fixed_checks_wanted(scan_config)
    if wanted and web_targets(scan_config.get("targets") or []):
        report("Loading the newest rules for the fixed checks")
        fresh_rules = await fetch_fresh_rules()

    logger.info("Bringing up sandbox session for scan %s", scan_id)
    set_scan_phase("sandbox_init")
    bundle = await session_manager.create_or_reuse(
        scan_id,
        image=image,
        local_sources=local_sources or [],
        extra_files=_with_builtin_helpers(extra_files, fresh_rules),
        status_sink=status_sink,
        proxy=proxy,
        proxy_upstream=proxy_upstream,
    )
    report("Waiting for the first model response")
    logger.info("Sandbox ready for scan %s", scan_id)
    set_scan_phase("agent_setup")

    sandbox_session = bundle["session"]

    async def _spill_to_workspace(output_id: str, text: str) -> str | None:
        """Write an oversized tool result into the sandbox; return its path or None."""
        path = f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"
        try:
            await sandbox_session.write(Path(path), io.BytesIO(text.encode("utf-8")))
        except Exception:
            logger.exception("failed to spill tool output to sandbox workspace")
            return None
        return path

    configure_spill_writer(_spill_to_workspace)

    sessions_to_close: list[SQLiteSession] = []
    mcp_registry: McpRegistry | None = None
    checks: FixedChecks | None = None
    set_current_checks(None)

    try:
        await configure_nuclei(sandbox_session)
        targets = scan_config.get("targets") or []
        scan_mode = str(scan_config.get("scan_mode") or "deep")
        is_whitebox = has_source_targets(targets)
        diff_scope = scan_config.get("diff_scope")
        is_diff_scoped = bool(isinstance(diff_scope, dict) and diff_scope.get("active"))
        skills = list(scan_config.get("skills") or [])
        root_task = build_root_task(scan_config)
        model_settings_for = functools.partial(
            make_model_settings,
            settings.llm.reasoning_effort,
            force_required_tool_choice=settings.llm.force_required_tool_choice,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            request_timeout=settings.llm.timeout,
            prompt_cache=settings.llm.prompt_cache,
            extra_headers=settings.llm.extra_headers,
            extra_body=settings.llm.extra_body,
        )
        run_config = RunConfig(
            model=resolved_model,
            model_provider=StrixProvider(),
            model_settings=model_settings_for(model_name=resolved_model),
            sandbox=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            trace_include_sensitive_data=False,
            # A hallucinated tool name is a recoverable model mistake, not a scan-ending
            # error: hand it back as a tool result so the agent can correct itself.
            tool_not_found_behavior="return_error_to_model",
        )

        def run_config_for(name: str) -> RunConfig:
            return dataclasses.replace(
                run_config,
                model=name,
                model_provider=provider_for_model(name, settings),
                model_settings=model_settings_for(model_name=name),
            )

        hooks = ReportUsageHooks(
            model=resolved_model,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            interactive=interactive,
            budget_policy=budget_policy,
            record_tool_timings=settings.telemetry.run_record_timings,
        )
        coordinator.set_budget_limit_setter(hooks.set_max_budget_usd)
        if interactive and budget_policy != "pause":
            coordinator.set_budget_extender(hooks.extend_budget)

        scope_context = build_scope_context(scan_config)
        set_scan_rate_limit(scan_config.get("rate_limit"))
        if fixed_checks_wanted(scan_config):
            checks = FixedChecks(
                session=sandbox_session,
                urls=[urls[0] for urls in web_targets(targets)],
                mode=scan_mode,
                image=image,
                run_dir=run_dir,
                report_state=report_state,
                scope=scope,
                rate_limit=scan_rate_limit(),
                upstream_proxy=bool(proxy_upstream),
                report_language=scan_config.get("report_language"),
                record_coverage=coverage_tools,
                earlier=(scan_config.get("retest") or {}).get("checks"),
                fresh=fresh_rules,
                levels=levels,
                folders=source.folders(targets),
            )
            checks.start()
            set_current_checks(checks)

        # Attach the run's MCP connections and hold their live sessions in a
        # per-run registry. The connections are source-agnostic: a caller
        # (the SaaS/pro product) can supply them as mcp_connection_requests, and
        # when it does not the command-line path reads them from
        # ~/.strix/mcp-servers.json here. Either way one shared engine routine
        # does the connecting and populating. Nothing is registered as an agent
        # tool: every agent reaches these connections on demand through the
        # list_mcps / describe_mcp / call_mcp tools, guided by brief static prompt
        # guidance when any connection exists. Fail-open: a missing config, or a
        # server that will not connect, must never break a run.
        from strix.tools.mcp import (
            McpConnectionRequest,
            McpRegistry,
            load_user_mcp_configs,
        )

        mcp_registry = McpRegistry()
        try:
            if mcp_connection_requests is None:
                # Command-line default: read the user's file and wrap each config
                # in a bare request (no provider or transform), so this path is
                # exactly the old behavior.
                mcp_requests = [
                    McpConnectionRequest(config=config) for config in load_user_mcp_configs()
                ]
            else:
                mcp_requests = mcp_connection_requests
            if mcp_requests:
                for request in mcp_requests:
                    mcp_registry.register(request)
                _record_mcp_connections(mcp_registry.names())
                report(
                    f"MCP: configured {len(mcp_registry)} connection(s); "
                    "connecting and listing tools"
                )
                scope_context["mcp_available"] = True
                scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)

                def _emit_mcp_status() -> None:
                    scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)
                    roster = _mcp_roster_payload(mcp_registry)
                    _persist_mcp_status(roster)
                    if mcp_status_sink is not None:
                        try:
                            mcp_status_sink(roster)
                        except Exception:
                            logger.exception("MCP status sink failed")

                mcp_registry.set_status_sink(_emit_mcp_status)
                _emit_mcp_status()
                warmup_task = mcp_registry.start_warmup(max_concurrency=6)
                await asyncio.wait(
                    {warmup_task},
                    timeout=_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS,
                )
        except Exception:
            logger.exception("Failed to configure user MCP servers; continuing without them")

        root_context = _merge_root_prompt_context(scope_context, extra_system_prompt_context)
        root_instructions = _compose_root_instructions_override(
            root_instructions_override,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            system_prompt_context=root_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            replace_scan_prompt=replace_root_scan_prompt,
        )

        root_agent = build_strix_agent(
            name="Root Agent",
            skills=skills,
            is_root=True,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=root_context,
            instructions_override=root_instructions,
            supports_images=supports_images,
            finish_tool=root_finish_tool,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            select_tools=select_tools,
            effort_levels=effort_levels,
            extra_tools=retest_tools,
        )

        if checks is not None and not is_resume:
            report("Running the fixed checks")
            if first_results := await checks.brief(FIRST_RESULTS_SECONDS):
                root_task = f"{root_task}\n\n{first_results}"

        if not is_resume:
            await coordinator.register(
                root_id,
                "Root Agent",
                parent_id=None,
                task=root_task,
                skills=skills,
            )

        child_factory_for = functools.partial(
            make_child_factory,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            system_prompt_context=scope_context,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            select_tools=select_tools,
            # A sub-agent picks an effort for each of its own sub-agents too.
            effort_levels=effort_levels,
            extra_tools=retest_tools,
        )
        child_agent_builder = child_factory_for(
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            supports_images=supports_images,
        )
        # Each effort or sub-agent model has its own tool-schema dialect, image input and API
        # route. The main model gets an entry too, so a sub-agent given it by
        # effort is saved with it and stays on it when a resume changes the main model.
        # Each entry is the factory, the run config and the context values for it.
        child_models: dict[str, tuple[Any, RunConfig, dict[str, Any]]] = {}
        for effort_model in [*resolved_effort_models, *subagent_models]:
            if effort_model in child_models:
                continue
            effort_supports_images = model_supports_images(effort_model)
            child_models[effort_model] = (
                child_factory_for(
                    chat_completions_tools=uses_chat_completions_tool_schema(
                        effort_model, settings
                    ),
                    strict_tool_schemas=supports_strict_tool_schemas(
                        effort_model, settings.llm.api_base
                    ),
                    supports_images=effort_supports_images,
                ),
                run_config_for(effort_model),
                {LLM_MODEL_KEY: effort_model, "supports_images": effort_supports_images},
            )

        async def spawn_child_agent(
            *, effort: int | None = None, model: str | None = None, **kwargs: Any
        ) -> dict[str, Any]:
            if model is not None:
                kwargs["model"] = _subagent_model(subagent_models, model)
                kwargs["effort"] = effort
            elif resolved_effort_models:
                kwargs["model"] = _effort_model(resolved_effort_models, effort)
                kwargs["effort"] = 1 if len(resolved_effort_models) == 1 else effort
            return await start_child_agent(
                child_models=child_models,
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
                **kwargs,
            )

        context: dict[str, Any] = {
            "coordinator": coordinator,
            "sandbox_session": bundle["session"],
            "proxy": bundle["proxy"],
            "mcp_registry": mcp_registry,
            "agent_id": root_id,
            "parent_id": None,
            "started_at": time.monotonic(),
            "interactive": interactive,
            "spawn_child_agent": spawn_child_agent,
            "scan_targets": build_scan_targets(scan_config),
            "approval_execution_facts": build_execution_facts(scope_context, local_sources or []),
            "max_context_images": settings.runtime.max_context_images,
            "supports_images": supports_images,
            "coverage_tools": coverage_tools,
            SUBAGENT_TURN_LIMITS_KEY: dict(subagent_turn_limits or {}),
        }

        root_session = open_agent_session(root_id, agents_db)
        sessions_to_close.append(root_session)
        await coordinator.attach_runtime(root_id, session=root_session, model=resolved_model)

        if is_resume:
            await respawn_subagents(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                parent_ctx=context,
                root_id=root_id,
                event_sink=event_sink,
                hooks=hooks,
                child_models=child_models,
            )

        initial_input: Any = [] if is_resume else root_task

        # Resume + new ``--instruction``: SDK replay drives root from
        # agents.db with ``initial_input=[]``, so a brand-new instruction
        # passed on the resume CLI would otherwise be silently ignored.
        # Inject it as a fresh user message in root's SDK session; the
        # next run cycle will replay it with the rest of the session.
        resume_instruction = str(scan_config.get("resume_instruction") or "").strip()
        if is_resume and resume_instruction:
            await coordinator.send(
                root_id,
                {
                    "from": "user",
                    "type": "instruction",
                    "priority": "high",
                    "content": resume_instruction,
                },
            )
            logger.info(
                "Resume: injected new instruction into root SDK session (len=%d)",
                len(resume_instruction),
            )

        async with coordinator._lock:
            root_status = coordinator.statuses.get(root_id)

        if checks is not None:
            await checks.deliver_to(functools.partial(_send_check_results, coordinator, root_id))

        set_scan_phase("agent_loop")
        result = await run_agent_loop(
            agent=root_agent,
            initial_input=initial_input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id=root_id,
            interactive=interactive,
            session=root_session,
            start_parked=bool(interactive and is_resume and root_status != "running"),
            event_sink=event_sink,
            hooks=hooks,
        )
        if not interactive and result is not None:
            final = getattr(result, "final_output", None)
            # Lifecycle tools mark the root completed.
            async with coordinator._lock:
                root_completed = coordinator.statuses.get(root_id) == "completed"
            if not root_completed:
                logger.error(
                    "Scan %s ended without calling finish_scan. The agent "
                    "emitted a text-only turn instead of a lifecycle tool call, "
                    "so no executive report was written. Final output (first "
                    "300 chars): %r",
                    scan_id,
                    str(final)[:300],
                )
        return result  # noqa: TRY300
    except BudgetExceededError as exc:
        logger.info("Scan %s stopped: %s", scan_id, exc)
        _note_exit_reason("budget_exceeded")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except RateLimitError as exc:
        logger.warning(
            "Scan %s stopped: persistent rate limit from the LLM provider (%s). "
            "Resume with 'amberowl --resume %s' once the limit clears.",
            scan_id,
            exc,
            scan_id,
        )
        _note_exit_reason("rate_limited")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except (asyncio.CancelledError, KeyboardInterrupt):
        logger.info("Scan %s interrupted by the user", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "running")
        raise
    except BaseException:
        logger.exception("Scan %s failed", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    finally:
        coordinator.action_approvals.block_pending()
        configure_spill_writer(None)
        # Settle descendants before closing sessions: on a clean finish a child
        # can still be mid-turn, and closing its session underneath it crashes it.
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.cancel_descendants(root_id)
        if checks is not None:
            with contextlib.suppress(Exception):
                await checks.stop()
            set_current_checks(None)
        for s in sessions_to_close:
            with contextlib.suppress(Exception):
                s.close()
        if mcp_registry is not None:
            with contextlib.suppress(Exception):
                await mcp_registry.close()
        with contextlib.suppress(Exception):
            await coordinator._maybe_snapshot()
        with contextlib.suppress(Exception):
            await _record_scope_blocks()
        if cleanup_on_exit:
            logger.info("Tearing down sandbox session for scan %s", scan_id)
            await session_manager.cleanup(scan_id)
        logger.info("Scan %s done", scan_id)
        teardown_logging()
