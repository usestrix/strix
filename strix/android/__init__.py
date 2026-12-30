"""Android Emulator (AVD) and ADB device management for agent-driven Android testing."""

import sys


def worker_flags() -> list[str]:
    """Frozen Strix dispatches workers directly. Python must skip the scanned cwd."""
    return [] if getattr(sys, "frozen", False) else ["-P", "-m"]
