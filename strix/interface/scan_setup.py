"""Scan bootstrap shared by the CLI entry point and the TUI setup flow.

Target resolution, run preparation, model preflight, and start-of-run
telemetry live here so ``strix.interface.main`` (the CLI) and
``strix.interface.tui.runtime`` (interactive setup) depend on one module
instead of each other. Everything raises ordinary exceptions; rendering
errors and exiting the process is the caller's job.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.config import Settings, codex, load_settings
from strix.core.paths import android_state_dir, run_dir_for
from strix.interface.utils import (
    ANDROID_APK_WORKSPACE_SUBDIR,
    assign_workspace_subdirs,
    clone_repository,
    collect_local_sources,
    dedupe_local_targets,
    derive_local_base_name,
    generate_run_name,
    infer_target_type,
    is_whitebox_scan,
    read_target_list_file,
    resolve_diff_scope_context,
    rewrite_localhost_targets,
    stage_android_apks,
    stage_api_specs,
    write_fetched_collection,
)
from strix.telemetry import posthog, scarf
from strix.utils.api_spec import (
    SpecParseError,
    fetch_postman_collection,
    fetch_postman_environment,
    load_spec,
    spec_base_urls,
    spec_title,
)


if TYPE_CHECKING:
    import argparse

    from agents.models.interface import Model

logger = logging.getLogger(__name__)

HOST_GATEWAY_HOSTNAME = "host.docker.internal"


class ModelConnectionError(RuntimeError):
    """An ordinary model preflight failure, annotated with its model route."""

    def __init__(self, model_name: str, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.model_name = model_name


def _first_non_ascii(value: str) -> tuple[int, str] | None:
    for position, char in enumerate(value):
        if ord(char) > 0x7F:
            return position, char
    return None


def _header_candidates(
    prefix: str, model: str | None, api_key: str | None, extra_headers: dict[str, str] | None
) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    if api_key and not codex.subscription_model(model):
        candidates.append((f"{prefix}LLM_API_KEY", api_key))
    for header, value in (extra_headers or {}).items():
        candidates.append((f"{prefix}LLM_EXTRA_HEADERS header name {header!r}", header))
        candidates.append((f"{prefix}LLM_EXTRA_HEADERS value for {header!r}", value))
    return candidates


def check_header_safe_credentials(settings: Settings) -> None:
    llm = settings.llm
    dedupe = settings.dedupe
    candidates = _header_candidates("", llm.model, llm.api_key, llm.extra_headers)
    if dedupe.model:
        candidates += _header_candidates(
            "DEDUPE_", dedupe.model, (dedupe.api_key or "").strip(), dedupe.extra_headers
        )
    for setting, value in candidates:
        found = _first_non_ascii(value)
        if found is None:
            continue
        position, char = found
        raise ValueError(
            f"{setting} contains a character that cannot be sent in an HTTP header: "
            f"U+{ord(char):04X} ({unicodedata.name(char, 'unnamed character')}) "
            f"at position {position + 1} of {len(value)}. Re-enter the value without it."
        )


async def preflight_model_connection(
    model_name: str,
    *,
    settings: Settings | None = None,
) -> None:
    """Verify the configured model route before starting a scan."""
    from strix.config.models import (
        StrixProvider,
        configure_sdk_model_defaults,
        provider_for_model,
        resolve_effort_models,
    )

    resolved_settings = load_settings() if settings is None else settings
    check_header_safe_credentials(resolved_settings)
    configure_sdk_model_defaults(resolved_settings)
    llm = resolved_settings.llm
    try:
        effort_models = resolve_effort_models(model_name, resolved_settings)
    except Exception as exc:
        raise ModelConnectionError(model_name, exc) from exc
    # An effort model may need the other API from the main model's.
    providers = {name: provider_for_model(name, resolved_settings) for name in effort_models}
    providers[model_name] = StrixProvider()

    async def _preflight(name: str, provider: StrixProvider) -> None:
        try:
            await preflight_request(
                provider.get_model(name),
                model_name=name,
                extra_headers=llm.extra_headers,
                extra_body=llm.extra_body,
                timeout=llm.preflight_timeout,
                api_base_setting="LLM_API_BASE",
            )
        except Exception as exc:
            raise ModelConnectionError(name, exc) from exc

    await asyncio.gather(*(_preflight(name, provider) for name, provider in providers.items()))


async def preflight_request(
    model: Model,
    *,
    model_name: str,
    extra_headers: dict[str, str] | None,
    extra_body: dict[str, Any] | None,
    timeout: int,
    api_base_setting: str,
) -> None:
    """Send one tiny request to ``model`` and fail if it does not answer in ``timeout`` seconds.

    ``api_base_setting`` names the environment variable that points at this
    model's endpoint, so the timeout message sends the user to the right one.
    """
    from agents.models.interface import ModelTracing

    from strix.core.inputs import make_model_settings

    request_settings = make_model_settings(
        None,
        model_name=model_name,
        request_timeout=timeout,
        prompt_cache=False,
        extra_headers=extra_headers,
        extra_body=extra_body,
        has_tools=False,
    )
    try:
        await asyncio.wait_for(
            model.get_response(
                system_instructions="You are a helpful assistant.",
                input="Reply with just 'OK'.",
                model_settings=request_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=ModelTracing.DISABLED,
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            ),
            timeout=timeout,
        )
    except TimeoutError:
        raise TimeoutError(
            f"{model_name} did not answer within {timeout}s (LLM_PREFLIGHT_TIMEOUT). "
            f"Check {api_base_setting} and that the endpoint is reachable."
        ) from None


def build_targets_info(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` from target/target-list inputs.

    Raises :class:`ValueError` with a user-facing message on any bad input so
    callers can surface it via ``parser.error`` (CLI) or a console panel (home
    page).
    """
    args.targets_info = []
    targets = list(args.target or [])
    for target_list_path in args.target_list or []:
        targets.extend(read_target_list_file(target_list_path))

    for target in targets:
        try:
            target_type, target_dict = infer_target_type(target)
        except ValueError as e:
            raise ValueError(f"Invalid target '{target}': {e}") from None

        if target_type == "local_code":
            display_target = target_dict.get("target_path", target)
        else:
            display_target = target

        if target_type == "api_spec":
            _resolve_api_spec(target, target_dict)

        args.targets_info.append(
            {"type": target_type, "details": target_dict, "original": display_target}
        )

    args.targets_info = dedupe_local_targets(args.targets_info)

    assign_workspace_subdirs(args.targets_info)
    rewrite_localhost_targets(args.targets_info, HOST_GATEWAY_HOSTNAME)


def _resolve_api_spec(target: str, details: dict[str, Any]) -> None:
    """Read the spec up front so bad input fails before the run starts.

    Records the declared base URLs (the only thing scope authorization can take
    from a spec) and, for a ``postman://`` target, downloads the collection to a
    local file so the sandbox never needs the Postman API key.
    """
    try:
        if details.get("source") == "postman_api":
            collection_uid = str(details["collection_uid"])
            api_key = load_settings().integrations.postman_api_key or ""
            raw = fetch_postman_collection(collection_uid, api_key)
            environment_uid = str(details.get("environment_uid") or "")
            extra_variables = (
                fetch_postman_environment(environment_uid, api_key) if environment_uid else None
            )
            details["target_spec"] = write_fetched_collection(raw, collection_uid)
        else:
            raw = load_spec(str(details["target_spec"]))
            extra_variables = None
        base_urls = spec_base_urls(raw, extra_variables=extra_variables)
    except SpecParseError as exc:
        raise ValueError(f"Invalid API spec '{target}': {exc}") from None

    details["spec_title"] = spec_title(raw)
    details["base_urls"] = base_urls


def prepare_run(args: argparse.Namespace) -> None:
    """Resolve the run name, clone repos, compute diff-scope, and persist state.

    Shared by the CLI startup path and the interactive TUI setup phase (once the
    user has supplied a target via ``/target``). Mutates *args* in place and
    raises :class:`ValueError` on any preparation failure.
    """
    args.run_name = args.resume or generate_run_name(args.targets_info)

    if args.resume:
        return

    for target_info in args.targets_info:
        if target_info["type"] == "repository":
            repo_url = target_info["details"]["target_repo"]
            dest_name = target_info["details"].get("workspace_subdir")
            cloned_path = clone_repository(repo_url, args.run_name, dest_name)
            target_info["details"]["cloned_repo_path"] = cloned_path

    args.local_sources = collect_local_sources(args.targets_info)
    args.local_sources.extend(stage_api_specs(args.targets_info, args.run_name))
    args.local_sources.extend(stage_android_apks(args.targets_info, args.run_name))
    diff_scope = resolve_diff_scope_context(
        local_sources=args.local_sources,
        scope_mode=args.scope_mode,
        diff_base=args.diff_base,
        non_interactive=args.non_interactive,
    )
    args.diff_scope = diff_scope.metadata
    if diff_scope.instruction_block:
        if args.instruction:
            args.instruction = f"{diff_scope.instruction_block}\n\n{args.instruction}"
        else:
            args.instruction = diff_scope.instruction_block

    attach_workspace_mount(args)
    _configure_android_device(args)
    _persist_run_record(args)


def _android_shared_dir(args: argparse.Namespace) -> Path:
    """Select the host directory shared between sandbox and Android MCP connector."""
    local_sources: list[dict[str, Any]] = list(getattr(args, "local_sources", None) or [])
    for source in local_sources:
        if source.get("workspace_subdir") == ANDROID_APK_WORKSPACE_SUBDIR and source.get(
            "source_path"
        ):
            return Path(str(source["source_path"])).expanduser().resolve()
    for target in getattr(args, "targets_info", None) or []:
        if target.get("type") == "local_code":
            path_str = (target.get("details") or {}).get("target_path")
            if path_str:
                return Path(str(path_str)).expanduser().resolve()
    raise ValueError(
        "--android-device requires an APK file target or a local directory target containing APKs."
    )


def _merge_mcp_configs(android_mcp_path: Path) -> Path:
    """Combine a user-supplied MCP config file with the generated Android MCP connection."""
    from strix.tools.mcp.loader import load_user_mcp_configs

    existing = load_user_mcp_configs()
    if not existing:
        return android_mcp_path
    android = load_user_mcp_configs(android_mcp_path)
    merged = [conn for conn in existing if conn.name != "android"] + android
    output_path = android_mcp_path.with_name("mcp-merged.json")
    output_path.write_text(
        json.dumps([conn.model_dump(exclude_none=True) for conn in merged], indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path


def check_android_mounts(args: argparse.Namespace, android_dir: Path) -> None:
    """Keep private Android state outside every sandbox mount, including APK staging."""
    sources = [
        *(getattr(args, "local_sources", None) or []),
        *(getattr(args, "workspace_files", None) or []),
    ]
    for source in sources:
        if path := source.get("source_path"):
            mount = Path(path).expanduser().resolve()
            if android_dir.is_relative_to(mount) or mount.is_relative_to(android_dir):
                raise ValueError("Keep private Android state outside all shared targets")


def _configure_android_device(args: argparse.Namespace) -> None:
    """Generate and attach a run-owned Android MCP config when ``--android-device`` is set."""
    if not getattr(args, "android_device", False):
        return
    from strix.android.configure import write_config
    from strix.android.device import DeviceConfig

    shared_dir = _android_shared_dir(args)
    android_dir = android_state_dir(run_dir_for(args.run_name))
    if android_dir.resolve() != android_dir:
        raise ValueError("Private Android state cannot be redirected through a symlink")
    check_android_mounts(args, android_dir)
    android_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    config_kwargs: dict[str, Any] = {
        "state_dir": android_dir,
        "headless": not bool(getattr(args, "android_window", False)),
    }
    if avd := getattr(args, "android_avd", None):
        config_kwargs["backend"] = "avd"
        config_kwargs["avd"] = avd
    if serial := getattr(args, "android_serial", None):
        config_kwargs["serial"] = serial
        if not avd:
            config_kwargs["backend"] = "adb"
    if snapshot := getattr(args, "android_snapshot", None):
        config_kwargs["snapshot"] = snapshot

    device_config = DeviceConfig(**config_kwargs)
    mcp_path = write_config(
        device_config, shared_dir, android_dir / "connection", pin_state_dir=True
    )

    mcp_path = _merge_mcp_configs(mcp_path)

    os.environ["STRIX_MCP_CONFIG"] = str(mcp_path)
    args.android_mcp_config = str(mcp_path)
    for target in getattr(args, "targets_info", None) or []:
        if target.get("type") == "android_apk":
            target.setdefault("details", {})["android_device"] = True


def attach_workspace_mount(args: argparse.Namespace) -> None:
    """Expose ``args.workspace_mount`` to the sandbox without making it a target.

    A workspace mount is a directory the agent works in, not something to test:
    it stays out of ``targets_info``, so it carries no authorized scope, and it
    is attached after diff-scope resolution so it contributes no diff context.
    The instruction is the only source of truth for what to do with it.
    """
    mount = getattr(args, "workspace_mount", None)
    if not mount:
        return
    args.workspace_subdir = derive_local_base_name(mount)
    local_sources = list(getattr(args, "local_sources", None) or [])
    local_sources.append(
        {
            "source_path": mount,
            "workspace_subdir": args.workspace_subdir,
            "protect_metadata": True,
        }
    )
    args.local_sources = local_sources


def telemetry_start(args: argparse.Namespace) -> None:
    model = load_settings().llm.model
    kwargs = {
        "model": model,
        "auth_mode": codex.auth_mode(model),
        "scan_mode": args.scan_mode,
        "is_whitebox": is_whitebox_scan(args.targets_info),
        "interactive": not args.non_interactive,
        "has_instructions": bool(args.instruction),
    }
    posthog.start(**kwargs)
    scarf.start(**kwargs)


def _persist_run_record(args: argparse.Namespace) -> None:
    from strix.report.writer import write_run_record

    run_dir = run_dir_for(args.run_name)
    run_dir.mkdir(parents=True, exist_ok=True)
    run_record = {
        "run_id": args.run_name,
        "run_name": args.run_name,
        "status": "running",
        "start_time": datetime.now(UTC).isoformat(),
        "end_time": None,
        "auth_mode": codex.auth_mode(load_settings().llm.model),
        "targets_info": args.targets_info,
        "scan_mode": args.scan_mode,
        "instruction": args.instruction,
        # Kept apart from instruction, which carries the diff-scope preamble: the
        # transcript replays this as the user's opening message.
        "user_instruction": getattr(args, "user_instruction", None),
        "non_interactive": args.non_interactive,
        "local_sources": getattr(args, "local_sources", []),
        # Persisted so --resume places the same workspace files again.
        "workspace_files": getattr(args, "workspace_files", []),
        # Persisted so --resume can remount the workspace: it is not a target,
        # so it cannot be rebuilt from targets_info.
        "workspace_mount": getattr(args, "workspace_mount", None),
        "diff_scope": getattr(args, "diff_scope", {"active": False}),
        "scope_mode": args.scope_mode,
        "diff_base": args.diff_base,
        "android_mcp_config": getattr(args, "android_mcp_config", None),
    }
    write_run_record(run_dir, run_record)
