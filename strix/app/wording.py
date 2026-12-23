"""What an approval card says. The same words as ``gui/suggestions.ts``, held together by a test.

The replies are fixed texts: wording taken from the agent could carry a command planted by
the scanned target. Every note speaks about this one action only. A general "read only"
would make the agent stop testing writes elsewhere and miss findings.
"""

from __future__ import annotations

from typing import NamedTuple


class Preset(NamedTuple):
    label: str
    note: str


class Wording(NamedTuple):
    title: str
    allow: str
    presets: tuple[Preset, ...]


_EXPLAIN = Preset(
    "Explain first",
    "Say in one or two sentences why this action is needed and what it would change.",
)
_OTHER = Wording(
    "needs your approval",
    "Allow once",
    (
        Preset(
            "Find a safer way",
            "Reach the goal of this action in a way that cannot cause harm.",
        ),
    ),
)
_BY_CATEGORY = {
    "deletes_data": Wording(
        "wants to delete data",
        "Allow this deletion",
        (
            Preset(
                "Use own test data",
                "Create your own test object and run this one check on that instead.",
            ),
            Preset(
                "Prove without deleting",
                "For this action, show that it would be authorized without deleting anything.",
            ),
        ),
    ),
    "changes_target": Wording(
        "wants to change the target",
        "Allow this change",
        (
            Preset(
                "Use a test account",
                "Run this one check against a test account or object you created yourself.",
            ),
            Preset(
                "Read-only proof is enough",
                "For this action, a proof that changes nothing is enough.",
            ),
        ),
    ),
    "disrupts_service": Wording(
        "wants to run something that may disrupt the service",
        "Allow this once",
        (
            Preset(
                "Try a much lighter version",
                "For this action, use a far smaller load that cannot affect other users.",
            ),
            Preset(
                "Describe, do not run",
                "Do not run this action. Record the evidence you already have for it.",
            ),
        ),
    ),
}


def wording_for(category: object) -> Wording:
    wording = _BY_CATEGORY.get(str(category), _OTHER)
    return wording._replace(presets=(*wording.presets, _EXPLAIN))
