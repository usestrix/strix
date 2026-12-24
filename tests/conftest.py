# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Shared test fixtures."""

from __future__ import annotations

import os


# LiteLLM downloads its model price table from GitHub at import time unless this
# is set. The live table changes under the suite (models move between providers),
# which broke pricing assertions and once routed a cost lookup to a provider whose
# auth starts an interactive device login. The bundled table is pinned by the lock
# file. Set before anything imports litellm.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

from typing import TYPE_CHECKING

import pytest

from strix.config import loader
from strix.core import own_runs, traffic
from strix.core.run_lock import release_runs
from strix.interface.tui import approval_history
from strix.report import cvss_rating
from strix.report.state import set_global_report_state
from tests.proxy_sandbox import build_proxy


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--shard", metavar="N/TOTAL", help="Run only part N of TOTAL of the suite.")


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Every test is in exactly one part, whatever order each job collects them in."""
    if not (shard := config.getoption("--shard")):
        return
    number, _, total = shard.partition("/")
    if not (number.isdigit() and total.isdigit() and 1 <= int(number) <= int(total)):
        raise pytest.UsageError(f"--shard needs N/TOTAL, such as 1/4, not {shard}")
    chosen = set(sorted(item.nodeid for item in items)[int(number) - 1 :: int(total)])
    config.hook.pytest_deselected(items=[item for item in items if item.nodeid not in chosen])
    items[:] = [item for item in items if item.nodeid in chosen]


@pytest.fixture(autouse=True)
def _forget_the_scan() -> Iterator[None]:
    """A scan that a test leaves behind would have its targets guarded in the next one."""
    yield
    set_global_report_state(None)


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
def _isolate_own_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """No test may note its scans in the developer's home folder."""
    monkeypatch.setattr(own_runs, "OWN_RUNS_DIR", tmp_path_factory.mktemp("own-runs"))


@pytest.fixture(autouse=True)
def _isolate_settings_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """A test that starts a scan saves its settings, and not in the developer's own file."""
    path = tmp_path_factory.mktemp("settings") / "cli-config.json"
    monkeypatch.setattr(loader, "_DEFAULT_PATH", path)


@pytest.fixture(autouse=True)
def _release_runs() -> Iterator[None]:
    """A test that prepares a scan must not leave its lock to the next one."""
    yield
    release_runs()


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


def pytest_make_parametrize_id(val: object) -> str | None:
    """A short name for a long value: Windows keeps the name of a test in a variable."""
    if isinstance(val, str | bytes) and len(val) > 200:
        return f"{type(val).__name__}-of-{len(val)}"
    return None


@pytest.fixture(scope="session")
def proxy_program(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The real proxy of the sandbox, built once."""
    return build_proxy(tmp_path_factory.mktemp("proxy"))
