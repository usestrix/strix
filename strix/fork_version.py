"""Version of this fork, shown beside the upstream Strix version.

The upstream version (``strix-agent`` in pyproject.toml) stays untouched: the
update check and telemetry compare it with PyPI. Users see both, e.g.
``1.8.1 (fork 1.0.0)``, in ``strix --version`` and the TUI.

Bump FORK_VERSION with each fork release: patch for fixes, minor for
features, major for breaking changes to reports or the CLI.
"""

from __future__ import annotations


FORK_VERSION = "1.13.0"


def display_version(upstream: str) -> str:
    """``"1.8.1 (fork 1.0.0)"`` for the upstream version ``"1.8.1"``."""
    return f"{upstream} (fork {FORK_VERSION})"
