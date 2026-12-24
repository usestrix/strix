"""The options of a scan that the start page shows as small tiles.

Checked with what the command line uses, so both accept the same. Values given there
fill the page. Files and secrets given there are listed and stay; the page adds to them.
"""

from __future__ import annotations

import math
import unicodedata
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from strix.core.checks import CHECK_PLANS, DEFAULT_CHECK_PLAN
from strix.core.checks.levels import PRESETS, checked, of_checks, without_consent
from strix.core.checks.nuclei import rules_date
from strix.core.report_language import normalize_report_language
from strix.core.secrets_vault import SecretVault
from strix.core.traffic import MAX_RATE_LIMIT, MIN_RATE_LIMIT
from strix.interface.utils import resolve_workspace_files
from strix.report.cvss_rating import (
    CVSS_VERSIONS,
    DEFAULT_CVSS_VERSION,
    normalize_cvss_version,
)
from strix.skills import get_available_skills, validate_requested_skills
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    import argparse

SCOPE_MODES = ("auto", "diff", "full")
MAX_SECRETS = 50
MAX_FILES = 50
MAX_SKILLS = 20
_MAX_TEXT = 8192
_NAMES = (
    "rate_limit",
    "report_language",
    "cvss_version",
    "check_plan",
    "fresh_rules",
    "all_ports",
    "check_levels",
    "skills",
    "scope_mode",
    "diff_base",
    "workspace_files",
)


def defaults(args: argparse.Namespace) -> dict[str, Any]:
    """What the tiles show first."""
    files = cast("list[dict[str, str]]", getattr(args, "workspace_files", None) or [])
    secrets = cast("list[str]", getattr(args, "secret_specs", None) or [])
    return {
        "rate_limit": getattr(args, "rate_limit", None),
        "report_language": getattr(args, "report_language", None) or "",
        "cvss_version": getattr(args, "cvss_version", None) or DEFAULT_CVSS_VERSION,
        "cvss_versions": list(CVSS_VERSIONS),
        "check_plan": getattr(args, "check_plan", None) or DEFAULT_CHECK_PLAN,
        "fresh_rules": bool(getattr(args, "fresh_rules", False)),
        "check_levels": {
            **(getattr(args, "check_levels", None) or {}),
            **({"ports": "all"} if getattr(args, "all_ports", False) else {}),
        },
        "level_presets": PRESETS,
        "rules_date": rules_date(),
        "scope_mode": getattr(args, "scope_mode", "auto"),
        "diff_base": getattr(args, "diff_base", None) or "",
        "skills": list(getattr(args, "skills", None) or []),
        "available_skills": [
            {
                "name": f"{category}/{skill['name']}",
                "description": str(skill["description"])[:300],
            }
            for category, skills in get_available_skills().items()
            for skill in skills
        ],
        "given_files": [file["source_path"] for file in files],
        # Never where a value comes from, and not the value either.
        "given_secrets": [spec.partition("=")[0] for spec in secrets],
    }


def _is_line(value: str) -> bool:
    # Not isprintable(): macOS puts a narrow space into the names of its screenshots.
    return not any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in value)


def _strings(payload: dict[str, Any], name: str, maximum: int) -> list[str]:
    values = payload.get(name, [])
    if not isinstance(values, list):
        raise TypeError(f"{name} must be a list of strings")
    cleaned: list[str] = []
    for value in cast("list[object]", values):
        if not isinstance(value, str) or len(value) > _MAX_TEXT or not _is_line(value):
            raise ValueError(f"{name} has an entry that is not one line of text")
        if value.strip():
            cleaned.append(value.strip())
    if len(cleaned) > maximum:
        raise ValueError(f"{name} has more than {maximum} entries")
    return list(dict.fromkeys(cleaned))


def _text(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name) or ""
    if not isinstance(value, str) or len(value) > 256 or not _is_line(value):
        raise ValueError(f"{name} must be one line of text")
    return value.strip()


def _rate_limit(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise TypeError("The rate limit must be a number")
    if not MIN_RATE_LIMIT <= value <= MAX_RATE_LIMIT:
        raise ValueError(
            f"The rate limit must be between {MIN_RATE_LIMIT:g} and {MAX_RATE_LIMIT:g}"
        )
    return float(value)


def _checks(payload: dict[str, Any]) -> dict[str, Any]:
    options: dict[str, Any] = {}
    if "check_plan" in payload:
        options["check_plan"] = _text(payload, "check_plan")
        if options["check_plan"] not in CHECK_PLANS:
            raise ValueError(f"check_plan must be one of: {', '.join(CHECK_PLANS)}")
    if "fresh_rules" in payload:
        if not isinstance(payload["fresh_rules"], bool):
            raise TypeError("fresh_rules must be true or false")
        options["fresh_rules"] = payload["fresh_rules"]
    if "check_levels" in payload:
        changes = checked(payload["check_levels"])
        if options.get("check_plan") == "classic" and of_checks(changes):
            raise ValueError("Without the fixed checks only the level 'topics' can be changed")
        options["check_levels"], options["all_ports"] = without_consent(changes)
    return options


def chosen(payload: dict[str, Any], given: dict[str, Any]) -> dict[str, Any]:
    """The options for the scan. ``given`` are those of the command line."""
    # What a page leaves out is as given there, whatever an earlier attempt chose.
    options: dict[str, Any] = {name: given.get(name) for name in _NAMES}
    if "rate_limit" in payload:
        options["rate_limit"] = _rate_limit(payload["rate_limit"])
    if "report_language" in payload:
        try:
            options["report_language"] = normalize_report_language(
                _text(payload, "report_language")
            )
        except ValueError as error:
            raise ValueError(f"Report language: {error}") from None
    if "cvss_version" in payload:
        options["cvss_version"] = normalize_cvss_version(_text(payload, "cvss_version"))
    options |= _checks(payload)
    if "skills" in payload:
        options["skills"] = _strings(
            payload, "skills", max(MAX_SKILLS, len(given.get("skills") or []))
        )
        if problem := validate_requested_skills(options["skills"], max_skills=None):
            raise ValueError(problem)
    if "scope_mode" in payload:
        options["scope_mode"] = _text(payload, "scope_mode")
        if options["scope_mode"] not in SCOPE_MODES:
            raise ValueError(f"scope_mode must be one of: {', '.join(SCOPE_MODES)}")
        options["diff_base"] = _text(payload, "diff_base") or None
        if (options["diff_base"] or "").startswith("-"):
            # git would take it for an option.
            raise ValueError("The base of the changes must be a branch or a commit")
    if "files" in payload:
        before = cast("list[dict[str, str]]", given.get("workspace_files") or [])
        kept = [f"{file['source_path']}:{file['workspace_path']}" for file in before]
        added = _strings(payload, "files", MAX_FILES)
        options["workspace_files"] = resolve_workspace_files([*kept, *added])
    return options


def secrets_from_page(entries: object) -> dict[str, str]:
    """Names and values. Errors never repeat a value."""
    if not isinstance(entries, list):
        raise TypeError("secrets must be a list")
    listed = cast("list[object]", entries)
    if len(listed) > MAX_SECRETS:
        raise ValueError(f"At most {MAX_SECRETS} secrets are possible")
    secrets: dict[str, str] = {}
    check = SecretVault()
    for number, entry in enumerate(listed, 1):
        fields = cast("dict[str, object]", entry) if isinstance(entry, dict) else {}
        name, value = fields.get("name"), fields.get("value")
        if not isinstance(name, str) or not isinstance(value, str) or len(value) > _MAX_TEXT:
            raise ValueError(f"Secret {number} is not a text or too long")
        name = name.strip()
        if name in secrets:
            raise ValueError(f"There are two secrets named {name}")
        # It would be read from its file without them, and would not work without a reason.
        if value != value.strip():
            raise ValueError(f"Secret {name or number} starts or ends with a space")
        check.register(name, value)
        secrets[name] = value
    return secrets


def save_secrets(secrets: dict[str, str]) -> list[str]:
    """One file each that only the user can read; returns them as ``--secret`` would."""
    folder = Path.home() / ".strix" / "secrets"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    folder.chmod(0o700)
    specs: list[str] = []
    try:
        for name, value in secrets.items():
            path = folder / uuid.uuid4().hex
            write_secret_text(path, value)
            specs.append(f"{name}=file:{path}")
    except BaseException:
        remove_secrets(specs)
        raise
    return specs


def remove_secrets(specs: list[str]) -> None:
    for spec in specs:
        Path(spec.partition("=file:")[2]).unlink(missing_ok=True)


__all__ = ["chosen", "defaults", "remove_secrets", "save_secrets", "secrets_from_page"]
