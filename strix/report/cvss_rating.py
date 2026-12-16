"""Which CVSS version rates findings, and the reasoning behind each vector.

CVSS 4.0 is the default; ``--cvss-version 3.1`` (or ``STRIX_CVSS_VERSION``)
switches a scan to CVSS 3.1. Either way the score and severity are computed
from the vector by the ``cvss`` library, never taken from the model, and every
base metric of the vector carries a one-line reason (``cvss_rationale``) so a
reader can check how it was chosen.
"""

from __future__ import annotations

import os
from typing import Any

from cvss import CVSS3

from strix.report.cvss4 import format_cvss4


CVSS_VERSION_ENV = "STRIX_CVSS_VERSION"
CVSS_VERSIONS = ("4.0", "3.1")
DEFAULT_CVSS_VERSION = "4.0"

# Base metrics per version, in vector order.
BASE_METRICS: dict[str, tuple[str, ...]] = {
    "4.0": ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"),
    "3.1": ("AV", "AC", "PR", "UI", "S", "C", "I", "A"),
}

_ALIASES = {"4": "4.0", "4.0": "4.0", "cvss4": "4.0", "3": "3.1", "3.1": "3.1", "cvss3": "3.1"}
_MAX_REASON_CHARS = 400

_active: str | None = None


def normalize_cvss_version(value: Any) -> str | None:
    """``"4.0"`` or ``"3.1"`` for a user's value, ``None`` when unset; raises on anything else."""
    if value is None or not str(value).strip():
        return None
    version = _ALIASES.get(str(value).strip().lower().removeprefix("cvss:").removeprefix("v"))
    if version is None:
        raise ValueError(f"{str(value)[:20]!r} is not a CVSS version: use 4.0 or 3.1")
    return version


def set_cvss_version(value: Any) -> str:
    """Set the version this process rates findings with; returns it."""
    global _active  # noqa: PLW0603
    _active = normalize_cvss_version(value) or _from_env()
    return _active


def reset_cvss_version() -> None:
    """Forget the scan's choice, so the env var or the default applies again."""
    global _active  # noqa: PLW0603
    _active = None


def get_cvss_version() -> str:
    """The version findings are rated with: the scan's, else the env var, else 4.0."""
    return _active or _from_env()


def _from_env() -> str:
    try:
        return normalize_cvss_version(os.environ.get(CVSS_VERSION_ENV)) or DEFAULT_CVSS_VERSION
    except ValueError:
        return DEFAULT_CVSS_VERSION


def validate_rationale(rationale: Any, version: str) -> tuple[dict[str, str], list[str]]:
    """The cleaned per-metric reasons for ``version``, or the errors to show the agent."""
    metrics = BASE_METRICS[version]
    example = f'{{"{metrics[0]}": "reachable over the internet without a VPN", ...}}'
    if not isinstance(rationale, dict) or not rationale:
        return {}, [
            f"cvss_rationale is required: one short reason per CVSS {version} base metric "
            f"({', '.join(metrics)}), saying what in the proof of concept set it, e.g. {example}"
        ]
    raw: dict[Any, Any] = rationale  # pyright: ignore[reportUnknownVariableType]
    given: dict[str, Any] = {str(k).strip().upper(): v for k, v in raw.items()}
    cleaned: dict[str, str] = {}
    missing: list[str] = []
    for metric in metrics:
        reason = given.get(metric)
        if not isinstance(reason, str) or not reason.strip():
            missing.append(metric)
            continue
        cleaned[metric] = " ".join(reason.split())[:_MAX_REASON_CHARS]
    errors: list[str] = []
    if missing:
        errors.append(
            f"cvss_rationale needs a reason for every CVSS {version} base metric; missing: "
            f"{', '.join(missing)}"
        )
    if unknown := sorted(set(given) - set(metrics)):
        errors.append(
            f"cvss_rationale has metrics that are not CVSS {version} base metrics: "
            f"{', '.join(unknown)} (expected {', '.join(metrics)})"
        )
    return cleaned, errors


def vector_values(vector: str) -> dict[str, str]:
    """``{"AV": "N", ...}`` from a ``CVSS:x.y/AV:N/...`` vector string."""
    values: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        metric, _, value = part.partition(":")
        if metric and value:
            values[metric] = value
    return values


def rationale_rows(report: dict[str, Any]) -> list[dict[str, str]]:
    """``[{metric, value, reason}]`` for a report's primary vector, in vector order."""
    rationale = report.get("cvss_rationale")
    vector = report.get("cvss_vector")
    version = report.get("cvss_version")
    if not isinstance(rationale, dict) or not isinstance(vector, str):
        return []
    values = vector_values(vector)
    order = BASE_METRICS.get(str(version), tuple(values))
    reasons: dict[str, Any] = rationale  # pyright: ignore[reportUnknownVariableType]
    return [
        {"metric": metric, "value": values.get(metric, ""), "reason": str(reasons[metric])}
        for metric in order
        if isinstance(reasons.get(metric), str)
    ]


_BREAKDOWN_KEYS = (
    ("AV", "attack_vector"),
    ("AC", "attack_complexity"),
    ("PR", "privileges_required"),
    ("UI", "user_interaction"),
    ("S", "scope"),
    ("C", "confidentiality"),
    ("I", "integrity"),
    ("A", "availability"),
)


def breakdown_vector(breakdown: Any) -> str:
    """``CVSS:3.1/AV:N/...`` from a 3.1 ``cvss_breakdown``, or "" when incomplete."""
    if not isinstance(breakdown, dict):
        return ""
    data: dict[str, Any] = breakdown  # pyright: ignore[reportUnknownVariableType]
    parts = [f"{short}:{data.get(key)}" for short, key in _BREAKDOWN_KEYS]
    if any(not isinstance(data.get(key), str) for _, key in _BREAKDOWN_KEYS):
        return ""
    return "CVSS:3.1/" + "/".join(parts)


def _rated(score: Any, severity: Any, vector: str) -> str:
    if not isinstance(score, int | float):
        return vector
    label = str(severity or "").title()
    return f"{score:.1f} ({label}) {vector}" if label else f"{score:.1f} {vector}"


def cvss_ratings(report: dict[str, Any]) -> list[tuple[str, str]]:
    """``[(label, text)]`` for every CVSS rating a report carries, the scan's version first.

    ``("CVSS 4.0", "9.3 (Critical) CVSS:4.0/...")``. A report from before the
    version choice existed shows its bare 3.1 score as ``CVSS``.
    """
    version = report.get("cvss_version")
    vector = report.get("cvss_vector")
    ratings: list[tuple[str, str]] = []
    if isinstance(version, str) and isinstance(vector, str):
        ratings.append(
            (f"CVSS {version}", _rated(report.get("cvss"), report.get("severity"), vector))
        )
    elif report.get("cvss") is not None:
        ratings.append(("CVSS", str(report.get("cvss"))))
    if version != "4.0" and (cvss4_text := format_cvss4(report.get("cvss4"))):
        ratings.append(("CVSS 4.0", cvss4_text))
    if version == "4.0" and (v31 := breakdown_vector(report.get("cvss_breakdown"))):
        ratings.append(("CVSS 3.1", _rated(*_score_cvss3(v31), v31)))
    return ratings


def _score_cvss3(vector: str) -> tuple[float | None, str]:
    try:
        parsed = CVSS3(vector)
    except Exception:  # noqa: BLE001 - shown unscored rather than failing the report
        return None, ""
    severity = str(parsed.severities()[0]).lower()
    return float(parsed.scores()[0]), "info" if severity == "none" else severity


def rationale_markdown(report: dict[str, Any]) -> str:
    """One ``- **AV:N** reason`` line per rated metric, or "" when the report has none."""
    return "\n".join(
        f"- **{row['metric']}:{row['value']}** {row['reason']}" for row in rationale_rows(report)
    )
