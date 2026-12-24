"""How far each check goes. The scan depth is a preset, and each value can be changed.

``topics`` is no check: it stands for the baseline rows that the agents work off, and is the
only one that costs model tokens.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

TOPICS = "topics"
# Every choice, the smallest first.
CHOICES: dict[str, tuple[str, ...]] = {
    "ports": ("100", "1000", "all"),
    "paths": ("off", "short", "long"),
    "nuclei": ("quick", "standard", "deep"),
    "tls": ("basic", "weaknesses", "ciphers"),
    "source": ("files", "history"),
    TOPICS: ("off", "on"),
}
PRESETS: dict[str, dict[str, str]] = {
    "quick": {
        "ports": "100",
        "paths": "off",
        "nuclei": "quick",
        "tls": "basic",
        "source": "files",
        TOPICS: "off",
    },
    "standard": {
        "ports": "1000",
        "paths": "short",
        "nuclei": "standard",
        "tls": "weaknesses",
        "source": "history",
        TOPICS: "on",
    },
    "deep": {
        "ports": "1000",
        "paths": "long",
        "nuclei": "deep",
        "tls": "ciphers",
        "source": "history",
        TOPICS: "on",
    },
}


def checked(changes: Any) -> dict[str, str]:
    """``changes`` if every name and value is known. They may come from a stored file."""
    if not isinstance(changes, dict):
        raise ValueError("the check levels are not a list of names and values")  # noqa: TRY004
    for name, value in changes.items():
        if name not in CHOICES:
            raise ValueError(f"unknown check level {name!r}, choose from {', '.join(CHOICES)}")
        if value not in CHOICES[name]:
            raise ValueError(f"{name} must be one of: {', '.join(CHOICES[name])}")
    return dict(changes)


def parse(given: Iterable[str]) -> dict[str, str]:
    """The changes from ``NAME=VALUE`` options."""
    changes: dict[str, str] = {}
    for text in given:
        name, sign, value = (part.strip().lower() for part in text.partition("="))
        if not sign:
            raise ValueError(f"{text!r} is not NAME=VALUE, for example ports=all")
        if name in changes:
            raise ValueError(f"{name} is given twice")
        changes |= checked({name: value})
    return changes


def resolve(
    mode: str, changes: Mapping[str, str] | None = None, *, all_ports: bool = False
) -> dict[str, str]:
    """The levels of a scan: those of its depth with the changes of the user.

    An unknown depth can come from a stored scan and counts as the default one.
    """
    consent = {"ports": "all"} if all_ports else {}
    return {**PRESETS.get(mode, PRESETS["deep"]), **(changes or {}), **consent}


def without_consent(changes: Mapping[str, str]) -> tuple[dict[str, str], bool]:
    """The changes, and apart from them whether every port may be asked for.

    The consent belongs to one target and is kept in one place, ``all_ports``.
    """
    all_ports = changes.get("ports") == "all"
    return {k: v for k, v in changes.items() if k != "ports" or not all_ports}, all_ports


def of_checks(levels: Mapping[str, str]) -> dict[str, str]:
    """``levels`` without what the agents do."""
    return {name: value for name, value in levels.items() if name != TOPICS}


def for_retest(before: Mapping[str, str], now: Mapping[str, str]) -> dict[str, str]:
    """Those of the earlier scan. Asking for every port needs the consent of this one."""
    ports = "all" if now["ports"] == "all" else "1000" if before["ports"] == "all" else ""
    return {**before, **({"ports": ports} if ports else {})}


def stored_levels(settings: Mapping[str, Any]) -> dict[str, str]:
    """The levels in the settings of ``checks.json``. A scan from before them had its preset."""
    if "levels" not in settings:
        return of_checks(PRESETS[settings["mode"]])
    levels = checked(settings["levels"])
    if set(levels) != set(CHOICES) - {TOPICS}:
        raise ValueError("the check levels are incomplete")
    return levels
