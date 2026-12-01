"""Shared test fixtures."""

from __future__ import annotations

import pytest

from strix.interface.tui import approval_history


@pytest.fixture(autouse=True)
def _isolate_mcp_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the whole suite from reading the developer's real MCP config.

    ``run_strix_scan`` connects the MCP servers listed in
    ``~/.strix/mcp-servers.json`` and threads an inventory of them into the
    prompt context. Without isolation, any test that drives the runner on a
    machine that has a real config would do real network I/O and see MCP
    connections it never asked for. Point the loader at a path that does not
    exist so it resolves to "no connections", and clear the per-run selection
    env vars. Tests that exercise the loader itself set their own
    ``STRIX_MCP_CONFIG`` after this runs and so override it.
    """
    missing = tmp_path_factory.mktemp("mcp-isolation") / "no-servers.json"
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(missing))
    monkeypatch.delenv("STRIX_MCP_ONLY", raising=False)
    monkeypatch.delenv("STRIX_MCP_EXCLUDE", raising=False)


@pytest.fixture(autouse=True)
def _isolate_cli_config(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """Keep the suite from reading the developer's saved ``~/.strix/cli-config.json``.

    Running ``strix`` persists the LLM settings it was started with, so a developer
    who scanned with ``STRIX_SUBAGENT_LLM=claude-code/sonnet`` would otherwise leak
    that model into every test that loads settings. Tests that exercise the loader
    set their own path after this runs and so override it. Opt-in live tests
    (``claude_code_live``, ``onepassword_live``) keep the developer's environment,
    since it is exactly what they exercise.
    """
    from strix.config import loader as config_loader  # noqa: PLC0415

    missing = tmp_path_factory.mktemp("cli-config-isolation") / "no-cli-config.json"
    monkeypatch.setattr(config_loader, "_DEFAULT_PATH", missing)
    monkeypatch.setattr(config_loader, "_override", None)
    monkeypatch.setattr(config_loader, "_cached", None)
    if any(request.node.get_closest_marker(m) for m in ("claude_code_live", "onepassword_live")):
        return
    for name in (
        "STRIX_SUBAGENT_LLM",
        "STRIX_SUBAGENT_REASONING_EFFORT",
        "STRIX_CLAUDE_CODE_CONFIG_DIR",
        "STRIX_CLAUDE_CODE_BIN",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "STRIX_OP_ENABLED",
        "STRIX_OP_VAULTS",
        "STRIX_OP_BIN",
        "STRIX_OP_TIMEOUT",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Rich output identical on every developer's machine.

    Many CLI tests force ``isatty()`` to ``True`` to exercise the human-readable
    code path and then assert on the plain text. Rich picks its color system
    from ``TERM``, ``COLORTERM``, and ``FORCE_COLOR``, so on a real terminal
    those assertions would meet ANSI escape codes instead of the words they
    look for. A dumb terminal renders the same text without any styling.
    """
    monkeypatch.setenv("TERM", "dumb")
    for name in ("COLORTERM", "FORCE_COLOR", "NO_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_wallet_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a developer's real mppx wallet out of the top-up tests.

    ``strix cloud billing topup`` chooses the Stripe Link flow or the
    preconfigured mppx wallet from these variables, so leaving them set would
    silently switch which branch a test runs.
    """
    for name in ("MPPX_ACCOUNT", "MPPX_STRIPE_SECRET_KEY", "MPPX_STRIPE_PAYMENT_METHOD"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_approval_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep approval history out of the developer's real ``~/.strix``."""
    monkeypatch.setattr(
        approval_history, "HISTORY_DIR", tmp_path_factory.mktemp("approval-history")
    )
