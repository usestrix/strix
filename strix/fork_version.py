"""Version of amberowl, this fork of Strix, shown beside the upstream Strix version.

The upstream version (``strix-agent`` in pyproject.toml) stays untouched; the
update notice and ``strix --update`` compare FORK_VERSION with the one on the
fork's main branch (strix/interface/fork_update.py). Users see both, e.g.
``1.0.0 (upstream 1.8.1)``, in ``amberowl --version`` and the TUI.

Bump FORK_VERSION with each fork release: patch for fixes, minor for
features, major for breaking changes to reports or the CLI.
"""

from __future__ import annotations


FORK_VERSION = "1.37.0"


def display_version(upstream: str) -> str:
    """``"1.0.0 (upstream 1.8.1)"`` for the upstream version ``"1.8.1"``."""
    return f"{FORK_VERSION} (upstream {upstream})"
