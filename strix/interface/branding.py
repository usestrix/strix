"""The name people see. Packages, settings and environment variables keep ``strix``."""

from __future__ import annotations

import sys
from pathlib import Path


APP_NAME = "amberowl"
PROJECT_URL = "https://github.com/jakobkretz/amberowl"
PANEL_TITLE = f"[bold white]{APP_NAME}"


def command() -> str:
    """The command to show in hints: as it was installed, with a pipx suffix if it has one."""
    name = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else ""
    if getattr(sys, "frozen", False) and name:
        # A packaged binary is one file, and only its own name starts it.
        return name
    name = name.removesuffix(".exe")
    if name.startswith("strix"):
        # Every install has both commands, with the same suffix.
        name = APP_NAME + name.removeprefix("strix")
    return name if name.startswith(APP_NAME) else APP_NAME


__all__ = ["APP_NAME", "PANEL_TITLE", "PROJECT_URL", "command"]
