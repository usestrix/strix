"""What the page and the window say, from ``texts.json``. The page is built from the same file.

The replies are fixed texts: wording taken from the agent could carry a command planted by
the scanned target. Every note speaks about one action only. A general "read only" would
make the agent stop testing writes elsewhere and miss findings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


TEXTS: dict[str, Any] = json.loads(
    Path(__file__).with_name("texts.json").read_text(encoding="utf-8")
)


def wording_for(category: object) -> dict[str, Any]:
    """Title, label of the button that allows, and notes to block with."""
    known = TEXTS["approvals"]
    wording = known.get(str(category), known["other"])
    return {**wording, "presets": [*wording["presets"], TEXTS["explain"]]}
