"""Race-condition helper placed into every sandbox.

``strix/core/race_helper.py`` is a standalone script (standard library, plus
``h2`` when present) that releases many copies of a request at the same instant:
an HTTP/2 single-packet attack, or HTTP/1.1 last-byte sync. Agents run it as

    python3 /workspace/.strix/race/race.py --url https://host --request req.txt -n 10
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


RACE_DIR_SANDBOX_PATH = "/workspace/.strix/race"
RACE_HELPER_SANDBOX_PATH = f"{RACE_DIR_SANDBOX_PATH}/race.py"


def race_helper_source() -> str:
    return Path(__file__).with_name("race_helper.py").read_text(encoding="utf-8")


def race_sandbox_files() -> list[dict[str, Any]]:
    """``extra_files`` entry for the race helper."""
    return [
        {
            "workspace_path": RACE_HELPER_SANDBOX_PATH,
            "content": race_helper_source().encode("utf-8"),
        }
    ]
