"""Version of amberowl, this fork of Strix, shown beside the upstream Strix version.

The upstream version (``version`` in pyproject.toml) stays untouched; the
update notice and ``strix --update`` compare FORK_VERSION with the one on the
fork's main branch (strix/interface/fork_update.py). Users see both, e.g.
``1.0.0 (upstream 1.8.1)``, in ``amberowl --version`` and the TUI.

Bump FORK_VERSION with each fork release: patch for fixes, minor for
features, major for breaking changes to reports or the CLI.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version


FORK_VERSION = "1.48.10"


# The package was named like upstream's before 1.39.1.
FORMER_PACKAGE = "strix-agent"
PACKAGE = "amberowl"


def installed_version() -> str:
    """The upstream version of the installed package, or PackageNotFoundError."""
    try:
        # Spelled out: PyInstaller only bundles the metadata of names it can read here.
        return version("amberowl")
    except PackageNotFoundError:
        # A checkout that was updated with git, without installing it again.
        return version(FORMER_PACKAGE)


def display_version(upstream: str) -> str:
    """``"1.0.0 (upstream 1.8.1)"`` for the upstream version ``"1.8.1"``."""
    return f"{FORK_VERSION} (upstream {upstream})"
