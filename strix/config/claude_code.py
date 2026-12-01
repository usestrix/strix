"""Claude Code backend selection: ``STRIX_LLM=claude-code/<model>``.

Every Strix agent runs on a headless ``claude -p`` worker that uses the user's own
Claude Code login (design: docs/design/claude-code-backend.md §1-§2). This module owns
what is decided before a worker starts: prefix parsing, the effort mapping, locating
the CLI binary, the version gate, ``claude auth status``, the sanitised worker
environment and the worker argv. It mirrors :mod:`strix.config.codex`, the precedent
for a subscription-backed provider selected by prefix.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import shutil
import subprocess  # nosec B404 - runs only the resolved claude binary, never a shell
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from pydantic import BaseModel

from strix.config import codex
from strix.config.loader import _aliases_for, load_settings


if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic.fields import FieldInfo

    from strix.config.settings import ClaudeCodeSettings, Settings


logger = logging.getLogger(__name__)


PREFIX: Final = "claude-code/"
AUTH_MODE: Final = "claude_code"

MIN_CLI_VERSION: Final = (2, 1, 331)
# The CLI version the protocol contract was verified against (design Appendix A).
TESTED_CLI_VERSION: Final = (2, 1, 331)

CLI_EFFORTS: Final = frozenset({"low", "medium", "high", "xhigh", "max"})
_EFFORT_MAP: Final = {
    "none": "low",
    "minimal": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "xhigh",
    "max": "max",
}

MCP_SERVER_NAME: Final = "strix"
MCP_TOOL_TIMEOUT_MS: Final = 86_400_000
MAX_MCP_OUTPUT_TOKENS: Final = 200_000
WORKER_SETTINGS: Final = {"includeCoAuthoredBy": False, "includeGitInstructions": False}

_COMMAND_TIMEOUT_S: Final = 20
_VERSION_RE: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_COMMON_INSTALL_PATHS: Final = (
    "~/.local/bin/claude",
    "/opt/homebrew/bin/claude",
    "/usr/local/bin/claude",
)
_MACOS_BUNDLE_ROOT: Final = "Library/Application Support/Claude/claude-code"
_MACOS_BUNDLE_EXE: Final = ("claude.app", "Contents", "MacOS", "claude")

# Worker env vars Strix always sets (design §2.2).
_FIXED_WORKER_ENV: Final = {
    "ENABLE_TOOL_SEARCH": "false",
    "MCP_TOOL_TIMEOUT": str(MCP_TOOL_TIMEOUT_MS),
    "MAX_MCP_OUTPUT_TOKENS": str(MAX_MCP_OUTPUT_TOKENS),
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_ATTACHMENTS": "1",
    "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_AUTOUPDATER": "1",
}
# Stripped unless STRIX_CLAUDE_CODE_ALLOW_API_KEY: they move billing off the subscription.
_API_KEY_ENV_PREFIXES: Final = ("ANTHROPIC_", "CLAUDE_CODE_USE_")
# Always stripped: other providers' credentials and Strix's own configuration.
_STRIPPED_ENV_PREFIXES: Final = (
    "STRIX_",
    "LLM_",
    "OPENAI_",
    "LITELLM_",
    "DEDUPE_LLM_",
    "ACTION_APPROVAL_",
    "OP_",
)
_STRIPPED_ENV_SUFFIXES: Final = ("_API_KEY",)
# Always stripped: in -p mode it re-enables moving long MCP calls to background tasks,
# which would hand the model a synthetic "moved to the background" result (P6, R3).
# OP_SERVICE_ACCOUNT_TOKEN is also stripped explicitly (in addition to repr=False and OP_).
_ALWAYS_STRIPPED_ENV: Final = frozenset(
    {"CLAUDE_AUTO_BACKGROUND_TASKS", "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_TOKEN"}
)

_lossy_effort_logged: set[str] = set()


class ClaudeCodeConfigError(RuntimeError):
    """The Claude Code backend cannot start: missing/old CLI, bad config, not logged in."""


@dataclass(frozen=True)
class AuthStatus:
    """``claude auth status --json``. Identity fields (email, org) are never kept."""

    logged_in: bool
    auth_method: str | None = None
    api_provider: str | None = None
    subscription_type: str | None = None
    config_directory: str | None = None

    @property
    def first_party(self) -> bool:
        return self.api_provider == "firstParty"


# --- selection ---------------------------------------------------------------------


def cli_model(model_name: str | None) -> str | None:
    """The model token behind a ``claude-code/<model>`` STRIX_LLM, or None."""
    name = (model_name or "").strip()
    if not name.lower().startswith(PREFIX):
        return None
    return name[len(PREFIX) :].strip() or None


def is_claude_code(model_name: str | None) -> bool:
    return cli_model(model_name) is not None


def validate_subagent_llm(root_model: str | None, subagent_model: str | None) -> None:
    """Validate ``STRIX_SUBAGENT_LLM`` against ``STRIX_LLM``.

    Mixed engines in one agent graph are not supported, and per-role models are
    currently implemented only for the Claude Code backend.
    """
    sub = (subagent_model or "").strip()
    if not sub:
        return
    root = (root_model or "").strip()
    if not root:
        return
    root_cc = is_claude_code(root)
    sub_cc = is_claude_code(sub)
    if root_cc and not sub_cc:
        raise ClaudeCodeConfigError(
            f"STRIX_SUBAGENT_LLM={sub!r} must also use the 'claude-code/<model>' prefix "
            f"when STRIX_LLM={root!r}; mixed engines in one agent graph are not supported."
        )
    if not root_cc and sub_cc:
        raise ClaudeCodeConfigError(
            f"STRIX_SUBAGENT_LLM={sub!r} uses the Claude Code backend, but STRIX_LLM={root!r} "
            "does not; mixed engines in one agent graph are not supported."
        )
    if not root_cc:
        raise ClaudeCodeConfigError(
            f"STRIX_SUBAGENT_LLM={sub!r} is only supported with the Claude Code backend "
            "(STRIX_LLM=claude-code/<model>)."
        )


def auth_mode(model_name: str | None) -> str:
    """``"claude_code"`` for this backend, otherwise :func:`codex.auth_mode`."""
    return AUTH_MODE if is_claude_code(model_name) else codex.auth_mode(model_name)


def is_zero_cost(mode: str | None, cost_mode: str | None) -> bool:
    """Whether a run with this ``auth_mode`` records no metered cost (budgets off)."""
    return mode == "subscription" or (mode == AUTH_MODE and cost_mode == "zero")


def effort_for(reasoning_effort: str | None, *, env_var: str = "STRIX_REASONING_EFFORT") -> str:
    """Map ``STRIX_REASONING_EFFORT`` (or subagent effort) onto ``claude --effort``."""
    key = (reasoning_effort or "high").strip().lower()
    effort = _EFFORT_MAP.get(key)
    if effort is None:
        raise ClaudeCodeConfigError(
            f"{env_var}={reasoning_effort!r} has no Claude Code equivalent; "
            f"use one of {', '.join(sorted(_EFFORT_MAP))}."
        )
    if key in {"none", "minimal"} and key not in _lossy_effort_logged:
        _lossy_effort_logged.add(key)
        logger.info("Claude Code has no %r reasoning effort; using %r (its lowest).", key, effort)
    return effort


# --- binary resolution and version gate ----------------------------------------------


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _semver_key(name: str) -> tuple[int, int, int] | None:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", name)
    if match is None:
        return None
    return int(match[1]), int(match[2]), int(match[3])


def _macos_bundle_binary(home: Path) -> Path | None:
    """Newest ``~/Library/Application Support/Claude/claude-code/<semver>/<build>/…``."""
    root = home / _MACOS_BUNDLE_ROOT
    try:
        version_dirs = [
            (key, entry)
            for entry in root.iterdir()
            if entry.is_dir() and (key := _semver_key(entry.name)) is not None
        ]
    except OSError:
        return None
    for _, version_dir in sorted(version_dirs, key=lambda item: item[0], reverse=True):
        try:
            builds = [entry for entry in version_dir.iterdir() if entry.is_dir()]
        except OSError:
            continue
        candidates = [
            build.joinpath(*_MACOS_BUNDLE_EXE)
            for build in builds
            if _is_executable_file(build.joinpath(*_MACOS_BUNDLE_EXE))
        ]
        if candidates:
            return max(candidates, key=lambda path: path.stat().st_mtime)
    return None


def resolve_binary(settings: ClaudeCodeSettings | None = None) -> Path:
    """Locate the ``claude`` CLI (design §1.4).

    Order: ``STRIX_CLAUDE_CODE_BIN`` (if an executable file), ``claude`` on ``PATH``,
    the common install paths, then (macOS) the newest Claude desktop app bundle.
    """
    if settings is None:
        settings = load_settings().claude_code
    explicit = (settings.binary or "").strip()
    if explicit:
        path = Path(explicit).expanduser()
        if _is_executable_file(path):
            return path
        logger.warning(
            "STRIX_CLAUDE_CODE_BIN=%s is not an executable file; searching elsewhere.",
            explicit,
        )
    on_path = shutil.which("claude")
    if on_path:
        return Path(on_path)
    for candidate in _COMMON_INSTALL_PATHS:
        path = Path(candidate).expanduser()
        if _is_executable_file(path):
            return path
    if sys.platform == "darwin":
        bundled = _macos_bundle_binary(Path.home())
        if bundled is not None:
            return bundled
    raise ClaudeCodeConfigError(
        "Could not find the Claude Code CLI ('claude'). Install it "
        "(https://docs.anthropic.com/claude-code) or set STRIX_CLAUDE_CODE_BIN to its path."
    )


def _run(argv: list[str], env: Mapping[str, str] | None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell
            argv,
            capture_output=True,
            text=True,
            timeout=_COMMAND_TIMEOUT_S,
            check=False,
            env=dict(env) if env is not None else None,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ClaudeCodeConfigError(f"could not run {' '.join(argv)!r}: {exc}") from exc


def parse_version(text: str) -> tuple[int, int, int]:
    """``"2.1.331 (Claude Code)"`` → ``(2, 1, 331)``."""
    match = _VERSION_RE.search(text or "")
    if match is None:
        raise ClaudeCodeConfigError(f"unrecognised 'claude --version' output: {text!r}")
    return int(match[1]), int(match[2]), int(match[3])


def cli_version(binary: Path | str) -> tuple[int, int, int]:
    """The version reported by ``<binary> --version``."""
    result = _run([str(binary), "--version"], None)
    if result.returncode != 0:
        raise ClaudeCodeConfigError(
            f"'{binary} --version' failed (exit {result.returncode}): {result.stderr.strip()}"
        )
    return parse_version(result.stdout)


def _fmt(version: tuple[int, int, int]) -> str:
    return ".".join(str(part) for part in version)


def check_cli_version(version: tuple[int, int, int]) -> None:
    """Hard error below :data:`MIN_CLI_VERSION`; warn on a newer major than tested."""
    if version < MIN_CLI_VERSION:
        raise ClaudeCodeConfigError(
            f"Claude Code {_fmt(version)} is too old; Strix needs {_fmt(MIN_CLI_VERSION)} "
            "or newer. Update it with 'claude update'."
        )
    if version[0] > TESTED_CLI_VERSION[0]:
        logger.warning(
            "Claude Code %s is a newer major version than the tested %s; "
            "the stream-json contract may have changed.",
            _fmt(version),
            _fmt(TESTED_CLI_VERSION),
        )


# --- auth ---------------------------------------------------------------------------


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def parse_auth_status(text: str) -> AuthStatus:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ClaudeCodeConfigError("'claude auth status --json' did not return JSON") from exc
    if not isinstance(data, dict):
        raise ClaudeCodeConfigError("'claude auth status --json' did not return an object")
    return AuthStatus(
        logged_in=data.get("loggedIn") is True,
        auth_method=_opt_str(data.get("authMethod")),
        api_provider=_opt_str(data.get("apiProvider")),
        subscription_type=_opt_str(data.get("subscriptionType")),
        config_directory=_opt_str(data.get("configDirectory")),
    )


def auth_status(binary: Path | str, env: Mapping[str, str] | None = None) -> AuthStatus:
    """Run ``<binary> auth status --json`` under ``env`` (normally :func:`worker_env`).

    A logged-out CLI may exit non-zero but still print JSON, so stdout is parsed first.
    """
    result = _run([str(binary), "auth", "status", "--json"], env)
    try:
        return parse_auth_status(result.stdout)
    except ClaudeCodeConfigError:
        if result.returncode != 0:
            return AuthStatus(logged_in=False)
        raise


# --- worker environment ---------------------------------------------------------------


def _field_aliases(finfo: FieldInfo) -> list[str]:
    return [alias.upper() for alias in _aliases_for(finfo)]


def _strix_secret_env_names(settings: Settings) -> set[str]:
    """Env names of every Strix setting declared ``repr=False`` (keys, tokens, headers)."""
    names: set[str] = set()
    for sub_name in type(settings).model_fields:
        sub_model = getattr(settings, sub_name)
        if not isinstance(sub_model, BaseModel):
            continue
        for finfo in type(sub_model).model_fields.values():
            if finfo.repr is False:
                names.update(_field_aliases(finfo))
    return names


def _strip_env_var(name: str, *, allow_api_key: bool, secrets: set[str]) -> bool:
    upper = name.upper()
    if upper in _ALWAYS_STRIPPED_ENV or upper in secrets:
        return True
    if upper.startswith(_API_KEY_ENV_PREFIXES):
        return not allow_api_key
    if upper.startswith(_STRIPPED_ENV_PREFIXES):
        return True
    return upper.endswith(_STRIPPED_ENV_SUFFIXES)


def worker_env(
    settings: Settings,
    *,
    tmp_dir: Path | str | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """The sanitised environment for a ``claude`` worker (design §2.2).

    Starts from ``base_env`` (default ``os.environ``), drops Strix's configuration and
    secrets, other providers' keys, ``ANTHROPIC_*``/``CLAUDE_CODE_USE_*`` (unless
    ``STRIX_CLAUDE_CODE_ALLOW_API_KEY``) and ``CLAUDE_AUTO_BACKGROUND_TASKS``, then sets
    the fixed switches. ``CLAUDE_CONFIG_DIR`` is set only from
    ``STRIX_CLAUDE_CODE_CONFIG_DIR``; otherwise it is inherited untouched (normal login).
    """
    cc = settings.claude_code
    source = os.environ if base_env is None else base_env
    secrets = _strix_secret_env_names(settings)
    env = {
        name: value
        for name, value in source.items()
        if not _strip_env_var(name, allow_api_key=cc.allow_api_key, secrets=secrets)
    }
    if cc.config_dir:
        env["CLAUDE_CONFIG_DIR"] = str(Path(cc.config_dir).expanduser())
    env.update(_FIXED_WORKER_ENV)
    env["CLAUDE_CODE_PROMPT_CACHE_TTL"] = cc.cache_ttl
    idle_timeout = settings.llm.stream_idle_timeout
    if idle_timeout > 0:
        env["CLAUDE_STREAM_IDLE_TIMEOUT_MS"] = str(idle_timeout * 1000)
    if not settings.context.auto_compact:
        env["DISABLE_AUTO_COMPACT"] = "1"
    if tmp_dir is not None:
        env["CLAUDE_CODE_TMPDIR"] = str(tmp_dir)
    return env


# --- worker argv ----------------------------------------------------------------------


def strix_mcp_config(*, timeout_ms: int = MCP_TOOL_TIMEOUT_MS) -> dict[str, Any]:
    """The SDK-hosted ``strix`` MCP server config (design §3.1)."""
    return {
        "mcpServers": {
            MCP_SERVER_NAME: {
                "type": "sdk",
                "name": MCP_SERVER_NAME,
                "timeout": timeout_ms,
                "alwaysLoad": True,
                "disableAutoBackground": True,
            }
        }
    }


def _pin_sdk_servers(mcp_config: dict[str, Any]) -> dict[str, Any]:
    """Copy ``mcp_config`` with ``disableAutoBackground: true`` on every sdk server (P6)."""
    config = copy.deepcopy(mcp_config)
    servers = config.get("mcpServers")
    if not isinstance(servers, dict):
        raise TypeError("mcp_config must be {'mcpServers': {...}}")
    for server in servers.values():
        if isinstance(server, dict) and server.get("type") == "sdk":
            server["disableAutoBackground"] = True
    return config


def _compact_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def worker_argv(
    binary: Path | str,
    *,
    model: str,
    effort: str,
    system_prompt_file: Path | str,
    append_system_prompt_file: Path | str | None = None,
    mcp_config: dict[str, Any],
    max_turns: int,
    max_budget_usd: float | None = None,
    autocompact: str | int,
    session_id: str | None = None,
    resume_session_id: str | None = None,
    system_prompt_snapshot: str | None = None,
) -> list[str]:
    """The ``claude -p`` argv for one long-lived agent worker (design §2.1).

    Exactly one of ``session_id`` (a new session) or ``resume_session_id`` is required.
    """
    if (session_id is None) == (resume_session_id is None):
        raise ValueError("pass exactly one of session_id or resume_session_id")
    if effort not in CLI_EFFORTS:
        raise ValueError(f"effort must be one of {sorted(CLI_EFFORTS)}, got {effort!r}")
    if not model:
        raise ValueError("model is required")
    if max_turns < 1:
        raise ValueError("max_turns must be >= 1")
    argv = [
        str(binary),
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--model",
        model,
        "--effort",
        effort,
        "--system-prompt-file",
        str(system_prompt_file),
    ]
    if append_system_prompt_file is not None:
        argv += ["--append-system-prompt-file", str(append_system_prompt_file)]
    argv += [
        "--tools",
        "",
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        _compact_json(_pin_sdk_servers(mcp_config)),
        "--disable-slash-commands",
        "--allowedTools",
        f"mcp__{MCP_SERVER_NAME}",
        "--permission-prompts",
        "none",
        "--max-turns",
        str(max_turns),
    ]
    if max_budget_usd is not None:
        argv += ["--max-budget-usd", f"{max_budget_usd:g}"]
    argv += [
        "--autocompact",
        str(autocompact),
        "--settings",
        _compact_json(WORKER_SETTINGS),
    ]
    if system_prompt_snapshot is not None:
        if system_prompt_snapshot not in {"on", "off"}:
            raise ValueError(
                f"system_prompt_snapshot must be 'on' or 'off', got {system_prompt_snapshot!r}"
            )
        argv += ["--system-prompt-snapshot", system_prompt_snapshot]
    if session_id is not None:
        argv += ["--session-id", session_id]
    else:
        argv += ["--resume", str(resume_session_id)]
    return argv
