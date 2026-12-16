"""Shared test fixtures."""

from __future__ import annotations

import os


# LiteLLM downloads its model price table from GitHub at import time unless this
# is set. The live table changes under the suite (models move between providers),
# which broke pricing assertions and once routed a cost lookup to a provider whose
# auth starts an interactive device login. The bundled table is pinned by the lock
# file. Set before anything imports litellm.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
# Never send real telemetry from the suite. Reporting tests call the scarf and
# posthog senders; with telemetry on they POST to the live endpoints, and a
# stalled TLS read there hung the run. Telemetry tests set their own value.
os.environ.setdefault("STRIX_TELEMETRY", "false")

from typing import TYPE_CHECKING

import pytest

from strix.core import traffic
from strix.interface.tui import approval_history
from strix.report import cvss_rating


if TYPE_CHECKING:
    from collections.abc import Iterator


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


@pytest.fixture(autouse=True)
def _reset_scan_rate_limit() -> Iterator[None]:
    """The runner sets a process-wide rate limit; keep it from leaking between tests."""
    traffic.set_scan_rate_limit(None)
    yield
    traffic.set_scan_rate_limit(None)


@pytest.fixture(autouse=True)
def _reset_cvss_version(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The runner sets a process-wide CVSS version; keep it from leaking between tests."""
    monkeypatch.delenv(cvss_rating.CVSS_VERSION_ENV, raising=False)
    cvss_rating.reset_cvss_version()
    yield
    cvss_rating.reset_cvss_version()
