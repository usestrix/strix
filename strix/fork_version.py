"""Version of this fork, shown beside the upstream Strix version.

The upstream version (``strix-agent`` in pyproject.toml) stays untouched; the
update notice and ``strix --update`` compare FORK_VERSION with the one on the
fork's main branch (strix/interface/fork_update.py). Users see both, e.g.
``1.8.1 (fork 1.0.0)``, in ``strix --version`` and the TUI.

Bump FORK_VERSION with each fork release: patch for fixes, minor for
features, major for breaking changes to reports or the CLI.
"""

from __future__ import annotations


FORK_VERSION = "1.17.4"


def display_version(upstream: str) -> str:
    """``"1.8.1 (fork 1.0.0)"`` for the upstream version ``"1.8.1"``."""
    return f"{upstream} (fork {FORK_VERSION})"
