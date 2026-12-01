"""WP1: ``STRIX_LLM=claude-code/<model>`` selection and config (design §1-§2)."""

from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import ValidationError
from rich.console import Console

from strix.config import claude_code
from strix.config.claude_code import ClaudeCodeConfigError
from strix.config.settings import ClaudeCodeSettings, Settings
from strix.interface import environment, utils
from strix.llm import context_budget
from strix.report import state as state_module


if TYPE_CHECKING:
    from collections.abc import Iterator


_CC_ENV = (
    "STRIX_CLAUDE_CODE_BIN",
    "STRIX_CLAUDE_CODE_CONFIG_DIR",
    "STRIX_CLAUDE_CODE_MAX_PROCESSES",
    "STRIX_CLAUDE_CODE_ON_RATE_LIMIT",
    "STRIX_CLAUDE_CODE_RATE_LIMIT_MAX_WAIT",
    "STRIX_CLAUDE_CODE_CACHE_TTL",
    "STRIX_CLAUDE_CODE_AUTOCOMPACT",
    "STRIX_CLAUDE_CODE_COST",
    "STRIX_CLAUDE_CODE_ALLOW_API_KEY",
    "STRIX_CONTEXT_AUTO_COMPACT",
    "LLM_STREAM_IDLE_TIMEOUT",
    "STRIX_REASONING_EFFORT",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _CC_ENV:
        monkeypatch.delenv(name, raising=False)


def _executable(path: Path, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _fake_cli(path: Path, *, version: str = "2.1.331 (Claude Code)", auth: str = "") -> Path:
    auth_json = auth or json.dumps(
        {
            "loggedIn": True,
            "authMethod": "claude.ai",
            "apiProvider": "firstParty",
            "subscriptionType": "max",
            "configDirectory": "/home/u/.claude",
            "email": "someone@example.com",
        }
    )
    script = (
        "#!/bin/sh\n"
        f'if [ "$1" = "--version" ]; then echo \'{version}\'; exit 0; fi\n'
        'if [ "$1" = "auth" ]; then\n'
        f"  cat <<'JSON'\n{auth_json}\nJSON\n"
        '  [ -n "$FAKE_AUTH_EXIT" ] && exit "$FAKE_AUTH_EXIT"\n'
        "  exit 0\n"
        "fi\n"
        "exit 2\n"
    )
    return _executable(path, script)


# --- prefix and alias parsing --------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("claude-code/opus", "opus"),
        ("claude-code/haiku", "haiku"),
        ("  claude-code/claude-opus-5-5 ", "claude-opus-5-5"),
        ("Claude-Code/Sonnet", "Sonnet"),
        ("claude-code/", None),
        ("claude-code", None),
        ("anthropic/claude-opus-5-5", None),
        ("chatgpt/gpt-5.4", None),
        ("claude-opus-5-5", None),
        ("", None),
        (None, None),
    ],
)
def test_cli_model_parses_the_prefix(name: str | None, expected: str | None) -> None:
    assert claude_code.cli_model(name) == expected
    assert claude_code.is_claude_code(name) is (expected is not None)


def test_auth_mode_and_zero_cost() -> None:
    assert claude_code.auth_mode("claude-code/opus") == "claude_code"
    assert claude_code.auth_mode("chatgpt/gpt-5.4") == "subscription"
    assert claude_code.auth_mode("anthropic/claude-opus-5-5") == "api_key"
    assert claude_code.is_zero_cost("subscription", None)
    assert claude_code.is_zero_cost("claude_code", "zero")
    assert not claude_code.is_zero_cost("claude_code", "list")
    assert not claude_code.is_zero_cost("api_key", "zero")


# --- effort --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("strix", "cli"),
    [
        ("none", "low"),
        ("minimal", "low"),
        ("low", "low"),
        ("medium", "medium"),
        ("high", "high"),
        ("xhigh", "xhigh"),
        ("max", "max"),
        ("HIGH", "high"),
        (None, "high"),
    ],
)
def test_effort_table(strix: str | None, cli: str) -> None:
    assert claude_code.effort_for(strix) == cli
    assert cli in claude_code.CLI_EFFORTS


def test_lossy_effort_is_logged_once(caplog: pytest.LogCaptureFixture) -> None:
    claude_code._lossy_effort_logged.clear()
    with caplog.at_level("INFO", logger="strix.config.claude_code"):
        claude_code.effort_for("minimal")
        claude_code.effort_for("minimal")
    assert sum("minimal" in r.getMessage() for r in caplog.records) == 1


def test_unknown_effort_is_rejected() -> None:
    with pytest.raises(ClaudeCodeConfigError):
        claude_code.effort_for("extreme")


# --- settings ------------------------------------------------------------------------


def test_settings_defaults() -> None:
    cc = Settings().claude_code
    assert cc.binary is None
    assert cc.config_dir is None
    assert cc.max_processes == 12
    assert cc.on_rate_limit is None
    assert cc.rate_limit_max_wait == 19_800
    assert cc.cache_ttl == "1h"
    assert cc.autocompact == "auto"
    assert cc.cost == "list"
    assert cc.allow_api_key is False


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", "/x/claude")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_ON_RATE_LIMIT", "STOP")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_CACHE_TTL", "5m")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_AUTOCOMPACT", "150000")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_COST", "Zero")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_ALLOW_API_KEY", "true")
    cc = Settings().claude_code
    assert cc.binary == "/x/claude"
    assert cc.on_rate_limit == "stop"
    assert cc.cache_ttl == "5m"
    assert cc.autocompact == "150000"
    assert cc.cost == "zero"
    assert cc.allow_api_key is True


@pytest.mark.parametrize("value", ["99999", "lots", "-1"])
def test_autocompact_rejects_small_or_non_numeric(value: str) -> None:
    with pytest.raises(ValidationError):
        ClaudeCodeSettings(STRIX_CLAUDE_CODE_AUTOCOMPACT=value)


# --- binary resolution ---------------------------------------------------------------


@pytest.fixture
def fake_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    empty_path = tmp_path / "empty-path"
    empty_path.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(empty_path))
    # The machine's own /opt/homebrew or /usr/local install must not leak in.
    monkeypatch.setattr(
        claude_code, "_COMMON_INSTALL_PATHS", ("~/.local/bin/claude", str(tmp_path / "brew/claude"))
    )
    yield home


def test_explicit_binary_wins(fake_home: Path, tmp_path: Path) -> None:
    explicit = _executable(tmp_path / "custom" / "claude")
    _executable(fake_home / ".local/bin/claude")
    got = claude_code.resolve_binary(ClaudeCodeSettings(STRIX_CLAUDE_CODE_BIN=str(explicit)))
    assert got == explicit


def test_non_executable_explicit_binary_falls_through(
    fake_home: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    bad = tmp_path / "not-exec"
    bad.write_text("x", encoding="utf-8")
    local = _executable(fake_home / ".local/bin/claude")
    with caplog.at_level("WARNING", logger="strix.config.claude_code"):
        got = claude_code.resolve_binary(ClaudeCodeSettings(STRIX_CLAUDE_CODE_BIN=str(bad)))
    assert got == local
    assert "not an executable file" in caplog.text


def test_path_beats_install_locations(
    fake_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    on_path = _executable(tmp_path / "bin" / "claude")
    _executable(fake_home / ".local/bin/claude")
    monkeypatch.setenv("PATH", str(on_path.parent))
    assert claude_code.resolve_binary(ClaudeCodeSettings()) == on_path


def test_install_locations_in_order(fake_home: Path, tmp_path: Path) -> None:
    brew = _executable(tmp_path / "brew" / "claude")
    assert claude_code.resolve_binary(ClaudeCodeSettings()) == brew
    local = _executable(fake_home / ".local/bin/claude")
    assert claude_code.resolve_binary(ClaudeCodeSettings()) == local


def _bundle(home: Path, version: str, build: str) -> Path:
    return _executable(
        home
        / "Library/Application Support/Claude/claude-code"
        / version
        / build
        / "claude.app/Contents/MacOS/claude"
    )


def test_macos_bundle_newest_semver_wins(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    _bundle(fake_home, "2.1.99", "aaa")
    newest = _bundle(fake_home, "2.1.331", "5cdc5c10ac5c")
    _bundle(fake_home, "2.0.400", "bbb")
    # Not a semver directory, and a semver directory without an executable.
    (fake_home / "Library/Application Support/Claude/claude-code/latest").mkdir()
    (fake_home / "Library/Application Support/Claude/claude-code/9.9.9/x").mkdir(parents=True)
    assert claude_code.resolve_binary(ClaudeCodeSettings()) == newest


def test_macos_bundle_only_on_darwin(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    _bundle(fake_home, "2.1.331", "abc")
    with pytest.raises(ClaudeCodeConfigError, match="STRIX_CLAUDE_CODE_BIN"):
        claude_code.resolve_binary(ClaudeCodeSettings())


# --- version gate --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2.1.331 (Claude Code)", (2, 1, 331)),
        ("claude 3.0.1\n", (3, 0, 1)),
    ],
)
def test_parse_version(text: str, expected: tuple[int, int, int]) -> None:
    assert claude_code.parse_version(text) == expected


def test_parse_version_rejects_garbage() -> None:
    with pytest.raises(ClaudeCodeConfigError):
        claude_code.parse_version("Claude Code")


def test_cli_version_runs_the_binary(tmp_path: Path) -> None:
    fake = _fake_cli(tmp_path / "claude", version="2.1.400 (Claude Code)")
    assert claude_code.cli_version(fake) == (2, 1, 400)


def test_version_gate(caplog: pytest.LogCaptureFixture) -> None:
    claude_code.check_cli_version(claude_code.MIN_CLI_VERSION)
    claude_code.check_cli_version((2, 2, 0))
    with pytest.raises(ClaudeCodeConfigError, match="too old"):
        claude_code.check_cli_version((2, 1, 330))
    with caplog.at_level("WARNING", logger="strix.config.claude_code"):
        claude_code.check_cli_version((3, 0, 0))
    assert "newer major" in caplog.text


# --- auth status ---------------------------------------------------------------------


def test_auth_status_parses_and_drops_identity(tmp_path: Path) -> None:
    status = claude_code.auth_status(_fake_cli(tmp_path / "claude"), dict(os.environ))
    assert status.logged_in
    assert status.first_party
    assert status.auth_method == "claude.ai"
    assert status.subscription_type == "max"
    assert status.config_directory == "/home/u/.claude"
    assert "example.com" not in repr(status)


def test_auth_status_logged_out_with_nonzero_exit(tmp_path: Path) -> None:
    fake = _fake_cli(tmp_path / "claude", auth=json.dumps({"loggedIn": False}))
    env = {**os.environ, "FAKE_AUTH_EXIT": "1"}
    assert claude_code.auth_status(fake, env).logged_in is False


def test_auth_status_garbage_on_nonzero_exit_is_logged_out(tmp_path: Path) -> None:
    fake = _fake_cli(tmp_path / "claude", auth="not json")
    env = {**os.environ, "FAKE_AUTH_EXIT": "1"}
    assert claude_code.auth_status(fake, env).logged_in is False


# --- worker environment --------------------------------------------------------------

_BASE_ENV = {
    "PATH": "/usr/bin",
    "HOME": "/home/u",
    "LANG": "C.UTF-8",
    "ANTHROPIC_API_KEY": "sk-ant",
    "ANTHROPIC_AUTH_TOKEN": "tok",
    "ANTHROPIC_BASE_URL": "http://proxy",
    "CLAUDE_CODE_USE_BEDROCK": "1",
    "CLAUDE_CODE_USE_VERTEX": "1",
    "CLAUDE_AUTO_BACKGROUND_TASKS": "1",
    "LLM_API_KEY": "k",
    "OPENAI_API_KEY": "o",
    "OPENAI_BASE_URL": "http://o",
    "STRIX_LLM": "claude-code/opus",
    "PERPLEXITY_API_KEY": "p",
    "EXA_API_KEY": "e",
    "DEDUPE_LLM_API_KEY": "d",
    "GEMINI_API_KEY": "g",
    "CLAUDE_CONFIG_DIR": "/home/u/.claude-other",
}


def test_worker_env_strips_keys_and_sets_switches() -> None:
    env = claude_code.worker_env(Settings(), tmp_dir="/run/tmp", base_env=_BASE_ENV)
    for name in (
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_AUTO_BACKGROUND_TASKS",
        "LLM_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "STRIX_LLM",
        "PERPLEXITY_API_KEY",
        "EXA_API_KEY",
        "DEDUPE_LLM_API_KEY",
        "GEMINI_API_KEY",
    ):
        assert name not in env, name
    assert env["PATH"] == "/usr/bin"
    assert env["HOME"] == "/home/u"
    assert env["LANG"] == "C.UTF-8"
    # No profile setting: the user's CLAUDE_CONFIG_DIR is left untouched.
    assert env["CLAUDE_CONFIG_DIR"] == "/home/u/.claude-other"
    assert env["ENABLE_TOOL_SEARCH"] == "false"
    assert env["MCP_TOOL_TIMEOUT"] == "86400000"
    assert env["MAX_MCP_OUTPUT_TOKENS"] == "200000"
    assert env["CLAUDE_CODE_PROMPT_CACHE_TTL"] == "1h"
    for name in (
        "CLAUDE_CODE_DISABLE_AUTO_MEMORY",
        "CLAUDE_CODE_DISABLE_CLAUDE_MDS",
        "CLAUDE_CODE_DISABLE_ATTACHMENTS",
        "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_AUTOUPDATER",
    ):
        assert env[name] == "1", name
    assert env["CLAUDE_STREAM_IDLE_TIMEOUT_MS"] == "300000"
    assert env["CLAUDE_CODE_TMPDIR"] == "/run/tmp"
    assert "DISABLE_AUTO_COMPACT" not in env


def test_worker_env_allow_api_key_keeps_anthropic(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_ALLOW_API_KEY", "1")
    env = claude_code.worker_env(Settings(), base_env=_BASE_ENV)
    assert env["ANTHROPIC_API_KEY"] == "sk-ant"
    assert env["ANTHROPIC_BASE_URL"] == "http://proxy"
    assert env["CLAUDE_CODE_USE_BEDROCK"] == "1"
    # Still never inherited: other providers, Strix's config, auto-backgrounding.
    assert "CLAUDE_AUTO_BACKGROUND_TASKS" not in env
    assert "LLM_API_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert "CLAUDE_CODE_TMPDIR" not in env


def test_worker_env_profile_ttl_idle_and_autocompact(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_CONFIG_DIR", "~/.claude-strix")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_CACHE_TTL", "5m")
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "0")
    monkeypatch.setenv("STRIX_CONTEXT_AUTO_COMPACT", "false")
    env = claude_code.worker_env(Settings(), base_env=_BASE_ENV)
    assert env["CLAUDE_CONFIG_DIR"] == str(Path("~/.claude-strix").expanduser())
    assert env["CLAUDE_CODE_PROMPT_CACHE_TTL"] == "5m"
    assert "CLAUDE_STREAM_IDLE_TIMEOUT_MS" not in env
    assert env["DISABLE_AUTO_COMPACT"] == "1"


def test_worker_env_defaults_to_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDE_AUTO_BACKGROUND_TASKS", "1")
    monkeypatch.setenv("SOME_HARMLESS_VAR", "kept")
    env = claude_code.worker_env(Settings())
    assert env["SOME_HARMLESS_VAR"] == "kept"
    assert "CLAUDE_AUTO_BACKGROUND_TASKS" not in env


# --- worker argv (design §2.1 golden) ------------------------------------------------

_SESSION = "0b0e7f3e-8a1c-4f7e-9d43-2f1a9b6c1d00"


def test_worker_argv_golden() -> None:
    argv = claude_code.worker_argv(
        "/bin/claude",
        model="opus",
        effort="high",
        system_prompt_file="/run/.state/claude-code/a1/system_prompt.md",
        append_system_prompt_file="/run/.state/claude-code/a1/system_tail.md",
        mcp_config=claude_code.strix_mcp_config(),
        max_turns=500,
        max_budget_usd=10.0,
        autocompact="auto",
        session_id=_SESSION,
    )
    mcp = (
        '{"mcpServers":{"strix":{"type":"sdk","name":"strix","timeout":86400000,'
        '"alwaysLoad":true,"disableAutoBackground":true}}}'
    )
    assert argv == [
        "/bin/claude",
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--model",
        "opus",
        "--effort",
        "high",
        "--system-prompt-file",
        "/run/.state/claude-code/a1/system_prompt.md",
        "--append-system-prompt-file",
        "/run/.state/claude-code/a1/system_tail.md",
        "--tools",
        "",
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        mcp,
        "--disable-slash-commands",
        "--allowedTools",
        "mcp__strix",
        "--permission-prompts",
        "none",
        "--max-turns",
        "500",
        "--max-budget-usd",
        "10",
        "--autocompact",
        "auto",
        "--settings",
        '{"includeCoAuthoredBy":false,"includeGitInstructions":false}',
        "--session-id",
        _SESSION,
    ]


def test_worker_argv_minimal_resume() -> None:
    argv = claude_code.worker_argv(
        Path("/bin/claude"),
        model="claude-haiku-5-5",
        effort="low",
        system_prompt_file=Path("/p.md"),
        mcp_config=claude_code.strix_mcp_config(),
        max_turns=3,
        autocompact=150000,
        resume_session_id=_SESSION,
    )
    assert "--append-system-prompt-file" not in argv
    assert "--max-budget-usd" not in argv
    assert "--session-id" not in argv
    assert argv[-2:] == ["--resume", _SESSION]
    assert argv[argv.index("--autocompact") + 1] == "150000"


def test_worker_argv_pins_disable_auto_background() -> None:
    supplied: dict[str, Any] = {
        "mcpServers": {"strix": {"type": "sdk", "name": "strix", "disableAutoBackground": False}}
    }
    argv = claude_code.worker_argv(
        "claude",
        model="opus",
        effort="max",
        system_prompt_file="/p.md",
        mcp_config=supplied,
        max_turns=1,
        autocompact="auto",
        session_id=_SESSION,
    )
    config = json.loads(argv[argv.index("--mcp-config") + 1])
    assert config["mcpServers"]["strix"]["disableAutoBackground"] is True
    # The caller's dict is not mutated.
    assert supplied["mcpServers"]["strix"]["disableAutoBackground"] is False


@pytest.mark.parametrize(
    ("session_id", "resume"),
    [(None, None), (_SESSION, _SESSION)],
)
def test_worker_argv_requires_exactly_one_session_arg(
    session_id: str | None, resume: str | None
) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        claude_code.worker_argv(
            "claude",
            model="opus",
            effort="high",
            system_prompt_file="/p.md",
            mcp_config=claude_code.strix_mcp_config(),
            max_turns=1,
            autocompact="auto",
            session_id=session_id,
            resume_session_id=resume,
        )


def test_worker_argv_rejects_unknown_effort() -> None:
    with pytest.raises(ValueError, match="effort"):
        claude_code.worker_argv(
            "claude",
            model="opus",
            effort="minimal",
            system_prompt_file="/p.md",
            mcp_config=claude_code.strix_mcp_config(),
            max_turns=1,
            autocompact="auto",
            session_id=_SESSION,
        )


# --- context budget ------------------------------------------------------------------


def test_context_window_prefers_the_reported_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(context_budget, "_observed_context_windows", {})
    looked_up: list[str] = []

    def fake_info(model: str) -> None:
        looked_up.append(model)

    monkeypatch.setattr(context_budget, "_safe_get_model_info", fake_info)
    context_budget._model_info.cache_clear()
    try:
        name = "claude-code/fable-test"
        assert context_budget.context_window(name) == Settings().context.fallback_context_tokens
        # LiteLLM is asked for the bare CLI model, never the claude-code/ form.
        assert looked_up == ["fable-test"]
        context_budget.record_context_window(name, 1_000_000)
        context_budget.record_context_window(name, 5)
        assert context_budget.context_window(name) == 1_000_000
    finally:
        context_budget._model_info.cache_clear()


# --- validate_environment ------------------------------------------------------------


@pytest.fixture
def cc_env(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.setenv("STRIX_LLM", "claude-code/opus")
    for name in ("LLM_API_KEY", "OPENAI_API_KEY", "LLM_API_BASE", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    errors: list[str] = []
    monkeypatch.setattr(environment, "report_error", errors.append)
    monkeypatch.setattr(environment, "load_settings", Settings)
    monkeypatch.setattr(environment, "Console", lambda: Console(width=400))
    return errors


def test_validate_environment_ok(
    cc_env: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(_fake_cli(tmp_path / "claude")))
    environment.validate_environment()
    assert cc_env == []


def test_validate_environment_missing_cli(
    cc_env: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(claude_code, "resolve_binary", _raise_not_found)
    with pytest.raises(SystemExit) as exc:
        environment.validate_environment()
    assert exc.value.code == 1
    assert cc_env == ["claude_code_cli_unavailable"]
    assert "STRIX_CLAUDE_CODE_BIN" in capsys.readouterr().out


def _raise_not_found(_settings: Any) -> Path:
    raise ClaudeCodeConfigError("Could not find the Claude Code CLI; set STRIX_CLAUDE_CODE_BIN")


def test_validate_environment_old_cli(
    cc_env: list[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _fake_cli(tmp_path / "claude", version="2.1.300 (Claude Code)")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(fake))
    with pytest.raises(SystemExit):
        environment.validate_environment()
    assert cc_env == ["claude_code_cli_unavailable"]
    assert "too old" in capsys.readouterr().out


def test_validate_environment_not_logged_in(
    cc_env: list[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = _fake_cli(tmp_path / "claude", auth=json.dumps({"loggedIn": False}))
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(fake))
    with pytest.raises(SystemExit):
        environment.validate_environment()
    assert cc_env == ["claude_code_not_signed_in"]
    assert "claude auth login" in capsys.readouterr().out


def test_validate_environment_warns_on_ignored_provider_settings(
    cc_env: list[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(_fake_cli(tmp_path / "claude")))
    monkeypatch.setenv("LLM_API_KEY", "sk-unused")
    monkeypatch.setenv("LLM_API_BASE", "http://unused")
    environment.validate_environment()
    out = capsys.readouterr().out
    assert "LLM_API_KEY" in out
    assert "LLM_API_BASE" in out
    assert "sk-unused" not in out
    assert cc_env == []


def test_validate_environment_does_not_need_llm_api_key(
    cc_env: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(_fake_cli(tmp_path / "claude")))
    environment.validate_environment()
    assert "STRIX_LLM" not in str(cc_env)


# --- auth_mode plumbing --------------------------------------------------------------


@pytest.mark.parametrize(("cost", "zero"), [("list", False), ("zero", True)])
def test_report_state_records_claude_code_auth_mode(
    monkeypatch: pytest.MonkeyPatch, cost: str, *, zero: bool
) -> None:
    monkeypatch.setenv("STRIX_LLM", "claude-code/opus")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_COST", cost)
    monkeypatch.setattr(state_module, "load_settings", Settings)
    monkeypatch.setattr(utils, "load_settings", Settings)
    report = state_module.ReportState(run_name="cc-run")
    assert report.run_record["auth_mode"] == "claude_code"
    assert report.run_record["cost_mode"] == cost
    assert report._llm_usage.zero_cost is zero
    assert utils.is_subscription_run(report) is zero
    assert utils.subscription_label(report) == "Claude Code subscription"


def test_subscription_label_for_other_routes() -> None:
    chatgpt = SimpleNamespace(run_record={"auth_mode": "subscription"})
    api_key = SimpleNamespace(run_record={"auth_mode": "api_key"})
    assert utils.subscription_label(chatgpt) == "ChatGPT subscription"
    assert utils.is_subscription_run(chatgpt) is True
    assert utils.subscription_label(api_key) is None
    assert utils.is_subscription_run(api_key) is False


# --- per-role subagent model settings & validation -----------------------------------


def test_subagent_llm_settings_defaults_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    defaults = Settings().llm
    assert defaults.subagent_model is None
    assert defaults.subagent_reasoning_effort is None

    monkeypatch.setenv("STRIX_SUBAGENT_LLM", "claude-code/sonnet")
    monkeypatch.setenv("STRIX_SUBAGENT_REASONING_EFFORT", "MEDIUM")
    configured = Settings().llm
    assert configured.subagent_model == "claude-code/sonnet"
    assert configured.subagent_reasoning_effort == "medium"

    monkeypatch.setenv("STRIX_SUBAGENT_REASONING_EFFORT", "")
    assert Settings().llm.subagent_reasoning_effort is None


def test_validate_subagent_llm_rules() -> None:
    # Unset is always allowed.
    claude_code.validate_subagent_llm("claude-code/opus", None)
    claude_code.validate_subagent_llm("anthropic/claude-opus-4-6", None)
    claude_code.validate_subagent_llm("claude-code/opus", "")
    # Both claude-code/ is allowed.
    claude_code.validate_subagent_llm("claude-code/opus", "claude-code/sonnet")

    # Mixed engines: root claude-code, subagent non-claude-code.
    with pytest.raises(ClaudeCodeConfigError, match="mixed engines"):
        claude_code.validate_subagent_llm("claude-code/opus", "anthropic/claude-sonnet-4-5")

    # Mixed engines: root non-claude-code, subagent claude-code.
    with pytest.raises(ClaudeCodeConfigError, match="mixed engines"):
        claude_code.validate_subagent_llm("anthropic/claude-opus-4-6", "claude-code/sonnet")

    # Non-claude-code engine rejects STRIX_SUBAGENT_LLM clearly.
    with pytest.raises(ClaudeCodeConfigError, match="only supported with the Claude Code backend"):
        claude_code.validate_subagent_llm(
            "anthropic/claude-opus-4-6", "anthropic/claude-sonnet-4-5"
        )


@pytest.mark.parametrize(
    ("root", "sub", "expected_snippet"),
    [
        ("claude-code/opus", "anthropic/claude-sonnet-4-5", "mixed engines"),
        ("anthropic/claude-opus-4-6", "claude-code/sonnet", "mixed engines"),
        ("anthropic/claude-opus-4-6", "anthropic/claude-sonnet-4-5", "Claude Code backend"),
    ],
)
def test_validate_environment_rejects_invalid_subagent_llm(
    cc_env: list[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    root: str,
    sub: str,
    expected_snippet: str,
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(_fake_cli(tmp_path / "claude")))
    monkeypatch.setenv("STRIX_LLM", root)
    monkeypatch.setenv("STRIX_SUBAGENT_LLM", sub)
    with pytest.raises(SystemExit) as exc:
        environment.validate_environment()
    assert exc.value.code == 1
    assert cc_env == ["invalid_subagent_llm"]
    assert expected_snippet in capsys.readouterr().out


def test_validate_environment_accepts_claude_code_subagent_llm(
    cc_env: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_BIN", str(_fake_cli(tmp_path / "claude")))
    monkeypatch.setenv("STRIX_LLM", "claude-code/opus")
    monkeypatch.setenv("STRIX_SUBAGENT_LLM", "claude-code/sonnet")
    monkeypatch.setenv("STRIX_SUBAGENT_REASONING_EFFORT", "medium")
    environment.validate_environment()
    assert cc_env == []


@pytest.mark.asyncio
async def test_warm_up_llm_validates_and_preflights_subagent_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    main_module = importlib.import_module("strix.interface.main")
    preflighted: list[str] = []

    async def fake_preflight(model_name: str, *, settings: Any = None) -> None:
        del settings
        preflighted.append(model_name)

    monkeypatch.setattr(main_module, "load_settings", Settings)
    monkeypatch.setattr(main_module, "preflight_model_connection", fake_preflight)

    monkeypatch.setenv("STRIX_LLM", "claude-code/opus")
    monkeypatch.setenv("STRIX_SUBAGENT_LLM", "claude-code/sonnet")
    await main_module.warm_up_llm()
    assert preflighted == ["claude-code/opus", "claude-code/sonnet"]

    # Mixed engine raises ModelConnectionError wrapping ClaudeCodeConfigError.
    preflighted.clear()
    monkeypatch.setenv("STRIX_SUBAGENT_LLM", "anthropic/claude-sonnet-4-5")
    with pytest.raises(main_module.ModelConnectionError, match="mixed engines"):
        await main_module.warm_up_llm()
    assert preflighted == []
