"""Reporting tools — file vuln findings (with dedup + CVSS) and read them back.

``create_vulnerability_report`` / ``create_dependency_report`` file findings;
``list_reports`` / ``get_report`` let any agent (notably the root orchestrator)
review what's been filed so far across the whole scan.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.core.retest import as_list, as_mapping
from strix.report.cvss4 import score_cvss4
from strix.report.cvss_rating import BASE_METRICS, get_cvss_version, validate_rationale
from strix.report.machine_evidence import merge_machine_evidence
from strix.tools.chaining.capabilities import (
    merge_grants,
    normalize_grants,
    unreferenced_request_ids,
)
from strix.tools.nullish import clean_optional
from strix.tools.proxy.tools import existing_request_ids
from strix.tools.reporting.evidence_links import link_coverage, with_replay_exchanges
from strix.tools.reporting.machine_evidence import (
    check_machine_evidence,
    normalize_machine_evidence_refs,
    unverified_note,
)


if TYPE_CHECKING:
    from strix.report.state import ReportState


logger = logging.getLogger(__name__)


_CVSS_VALID = {
    "attack_vector": ["N", "A", "L", "P"],
    "attack_complexity": ["L", "H"],
    "privileges_required": ["N", "L", "H"],
    "user_interaction": ["N", "R"],
    "scope": ["U", "C"],
    "confidentiality": ["N", "L", "H"],
    "integrity": ["N", "L", "H"],
    "availability": ["N", "L", "H"],
}


_CODE_LOCATION_FIELDS = (
    "file",
    "start_line",
    "end_line",
    "snippet",
    "label",
    "fix_before",
    "fix_after",
)


def _validate_file_path(path: str) -> str | None:
    if not path or not path.strip():
        return "file path cannot be empty"
    p = PurePosixPath(path)
    if p.is_absolute():
        return f"file path must be relative, got absolute: '{path}'"
    if ".." in p.parts:
        return f"file path must not contain '..': '{path}'"
    return None


def _normalize_code_locations(
    raw: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    if not raw:
        return None
    cleaned: list[dict[str, Any]] = []
    for loc in raw:
        normalized: dict[str, Any] = {}
        for field in _CODE_LOCATION_FIELDS:
            if field not in loc or loc[field] is None:
                continue
            value = loc[field]
            if field in ("start_line", "end_line"):
                try:
                    normalized[field] = int(value)
                except (TypeError, ValueError):
                    continue
            else:
                text = (
                    str(value).strip("\n")
                    if field in ("snippet", "fix_before", "fix_after")
                    else str(value).strip()
                )
                if text:
                    normalized[field] = text
        if normalized.get("file") and normalized.get("start_line") is not None:
            cleaned.append(normalized)
    return cleaned or None


def _validate_code_locations(locations: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for i, loc in enumerate(locations):
        path_err = _validate_file_path(loc.get("file", ""))
        if path_err:
            errors.append(f"code_locations[{i}]: {path_err}")
        start = loc.get("start_line")
        if not isinstance(start, int) or start < 1:
            errors.append(f"code_locations[{i}]: start_line must be a positive integer")
        end = loc.get("end_line")
        if end is None:
            errors.append(f"code_locations[{i}]: end_line is required")
        elif not isinstance(end, int) or end < 1:
            errors.append(f"code_locations[{i}]: end_line must be a positive integer")
        elif isinstance(start, int) and end < start:
            errors.append(f"code_locations[{i}]: end_line ({end}) must be >= start_line ({start})")
    return errors


def _extract_cve(cve: str) -> str:
    match = re.search(r"CVE-\d{4}-\d{4,}", cve)
    return match.group(0) if match else cve.strip()


def _validate_cve(cve: str) -> str | None:
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
        return f"invalid CVE format: '{cve}' (expected 'CVE-YYYY-NNNNN')"
    return None


# Finding classes that usually hand the attacker something to build on: a
# session or role (authentication bypass, token forgery, privilege or mass
# assignment, account takeover), a credential, or other users' identifiers.
_ENABLING_CWES = frozenset(
    {
        "CWE-200", "CWE-203", "CWE-256", "CWE-257", "CWE-266", "CWE-269", "CWE-284",
        "CWE-285", "CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-302", "CWE-306",
        "CWE-312", "CWE-345", "CWE-347", "CWE-359", "CWE-384", "CWE-522", "CWE-532",
        "CWE-565", "CWE-620", "CWE-639", "CWE-640", "CWE-798", "CWE-862", "CWE-863",
        "CWE-915", "CWE-916",
    }
)  # fmt: skip
_ENABLING_TITLE_RE = re.compile(
    r"\b(?:auth\w*\s+bypass|login\s+bypass|takeover|forged|forgery\s+of\s+tokens?|"
    r"token\s+forg\w*|privilege\s+escalat\w*|impersonat\w*|alg.?none|"
    r"(?:credential|token|secret|password|session)s?\s+(?:leak|expos|disclos)\w*|"
    r"database\s+dump|user\s+enumerat\w*)",
    re.IGNORECASE,
)


def _grants_hint(cwe: str | None, title: str, grants: list[dict[str, Any]] | None) -> str | None:
    """A reminder to record ``grants`` when an enabling finding was filed without any."""
    if grants or not (
        (cwe and _extract_cwe(cwe) in _ENABLING_CWES) or _ENABLING_TITLE_RE.search(title)
    ):
        return None
    return (
        "No grants were recorded. Findings like this usually hand the attacker something "
        "the next step can use: a working session as another user or role "
        "(session_of_role, with the request_id of a captured request made with it), a "
        "credential or token (credential), or other users' ids or emails "
        "(identifiers_leaked). If this one does, add grants with "
        "update_vulnerability_report. A session gained this way (a login bypass, a forged "
        "token, an account you registered or promoted) is also a ready diff_replay identity."
    )


def _extract_cwe(cwe: str) -> str:
    match = re.search(r"CWE-\d+", cwe)
    return match.group(0) if match else cwe.strip()


def _validate_cwe(cwe: str) -> str | None:
    if not re.match(r"^CWE-\d+$", cwe):
        return f"invalid CWE format: '{cwe}' (expected 'CWE-NNN')"
    return None


def _calculate_cvss(breakdown: dict[str, str]) -> tuple[float, str, str]:
    from cvss import CVSS3

    vector = (
        f"CVSS:3.1/AV:{breakdown['attack_vector']}/AC:{breakdown['attack_complexity']}/"
        f"PR:{breakdown['privileges_required']}/UI:{breakdown['user_interaction']}/"
        f"S:{breakdown['scope']}/C:{breakdown['confidentiality']}/"
        f"I:{breakdown['integrity']}/A:{breakdown['availability']}"
    )

    try:
        cvss = CVSS3(vector)
        score = cvss.scores()[0]
        base_severity = cvss.severities()[0].lower()
    except Exception as exc:
        msg = f"Failed to calculate CVSS for validated vector: {vector}"
        raise ValueError(msg) from exc

    severity = "info" if base_severity == "none" else base_severity
    return score, severity, vector


def _apply_cvss_changes(fields: dict[str, Any], changes: dict[str, Any], errors: list[str]) -> None:
    """Collect revised CVSS inputs; :func:`_rate_dynamic_revision` turns them into a rating."""
    breakdown = fields.get("cvss_breakdown")
    if breakdown is not None:
        breakdown_errors = _validate_cvss_breakdown(breakdown)
        errors.extend(breakdown_errors)
        if not breakdown_errors:
            changes["cvss_breakdown"] = breakdown

    cvss4_vector = clean_optional(fields.get("cvss4_vector"))
    if cvss4_vector is not None:
        cvss4, cvss4_error = score_cvss4(cvss4_vector)
        if cvss4_error:
            errors.append(cvss4_error)
        else:
            changes["cvss4"] = cvss4

    if fields.get("cvss_rationale") is not None:
        changes["cvss_rationale"] = fields["cvss_rationale"]


def _rate_dynamic_revision(
    report_id: str, matched: dict[str, Any], changes: dict[str, Any]
) -> dict[str, Any] | None:
    """Rate a revised dynamic finding from the vector of this scan's CVSS version.

    That vector (``cvss4_vector`` for 4.0, ``cvss_breakdown`` for 3.1) sets the
    score and severity and needs a reason per metric; the other version's
    vector is stored beside it. Reasons alone may be corrected for the vector
    already on file, in that vector's own version.
    """
    version = get_cvss_version()
    primary_input = "cvss4" if version == "4.0" else "cvss_breakdown"
    raw_rationale = changes.pop("cvss_rationale", None)
    if primary_input not in changes and raw_rationale is None:
        return None
    errors: list[str] = []
    if primary_input not in changes:
        version = str(matched.get("cvss_version") or "")
        if version not in BASE_METRICS or not matched.get("cvss_vector"):
            errors.append(
                "cvss_rationale has no vector to explain: pass it with the revised "
                f"{'cvss4_vector' if primary_input == 'cvss4' else 'cvss_breakdown'}"
            )
    if not errors:
        rationale, errors = validate_rationale(raw_rationale, version)
    if errors:
        return {
            "success": False,
            "error": "Validation failed",
            "errors": errors,
            "report_id": report_id,
        }
    changes["cvss_rationale"] = rationale
    if primary_input not in changes:
        return None
    score, severity, vector = _primary_rating(
        version, changes.get("cvss_breakdown"), changes.get("cvss4")
    )
    # The rating belongs to the vector, so a revised vector carries its own
    # score, severity and reasons rather than leaving the old ones.
    changes.update(cvss=score, severity=severity, cvss_version=version, cvss_vector=vector)
    return None


def _read_cvss_inputs(
    version: str,
    breakdown: dict[str, str] | None,
    cvss4_vector: str | None,
    rationale: dict[str, str] | None,
) -> tuple[dict[str, Any] | None, dict[str, str], list[str]]:
    """Check a new report's CVSS inputs: the 4.0 rating, cleaned reasons and errors."""
    errors: list[str] = []
    if breakdown or version == "3.1":
        errors.extend(_validate_cvss_breakdown(breakdown))
    cvss4: dict[str, Any] | None = None
    cvss4_vector = clean_optional(cvss4_vector)
    if cvss4_vector is not None:
        cvss4, cvss4_error = score_cvss4(cvss4_vector)
        if cvss4_error:
            errors.append(cvss4_error)
    elif version == "4.0":
        errors.append(_missing_cvss4_error())
    cleaned, rationale_errors = validate_rationale(rationale, version)
    errors.extend(rationale_errors)
    return cvss4, cleaned, errors


def _missing_cvss4_error() -> str:
    return (
        "cvss4_vector is required: this scan rates findings with CVSS 4.0. Pass the base "
        "vector, e.g. CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N, and a "
        "cvss_rationale entry for each of its 11 metrics. cvss_breakdown (CVSS 3.1) is optional."
    )


def _primary_rating(
    version: str, breakdown: dict[str, str] | None, cvss4: dict[str, Any] | None
) -> tuple[float, str, str]:
    """``(score, severity, vector)`` for this scan's CVSS version, computed from its vector."""
    if version == "4.0":
        if cvss4 is None:
            raise ValueError(_missing_cvss4_error())
        return float(cvss4["score"]), str(cvss4["severity"]), str(cvss4["vector"])
    if breakdown is None:
        raise ValueError("cvss_breakdown is required: this scan rates findings with CVSS 3.1")
    return _calculate_cvss(breakdown)


_REQUIRED_FIELDS = {
    "title": "Title cannot be empty",
    "description": "Description cannot be empty",
    "impact": "Impact cannot be empty",
    "target": "Target cannot be empty",
    "technical_analysis": "Technical analysis cannot be empty",
    "poc_description": "PoC description cannot be empty",
    "poc_script_code": "PoC script/code is REQUIRED - provide the actual exploit/payload",
    "remediation_steps": "Remediation steps cannot be empty",
    "evidence": "Evidence cannot be empty - provide concrete proof of the finding",
    "assumptions": "Assumptions cannot be empty - state exploitability prerequisites",
}

_MAX_REMEDIATION_SUMMARY_CHARS = 300


def _clean_remediation_summary(value: Any) -> tuple[str | None, str | None]:
    """One line of recommendation for overview tables, or the error to show the agent.

    ``None`` means the caller passed nothing; an empty string is an error.
    """
    if value is None:
        return None, None
    summary = " ".join(str(value).split())
    if not summary:
        return None, (
            "remediation_summary cannot be empty - one sentence on how to fix this finding, "
            "for the report's overview table"
        )
    if len(summary) > _MAX_REMEDIATION_SUMMARY_CHARS:
        return None, (
            f"remediation_summary is {len(summary)} characters - keep it to one sentence of at "
            f"most {_MAX_REMEDIATION_SUMMARY_CHARS}; the details belong in remediation_steps"
        )
    return summary, None


def _dependency_remediation_summary(
    package_name: str, installed_version: str, fixed_version: str | None
) -> str:
    """The default one-line fix for a vulnerable package."""
    fixed = (fixed_version or "").strip()
    if fixed:
        summary = f"Upgrade {package_name} from {installed_version} to {fixed} or later."
    else:
        summary = (
            f"Replace or patch {package_name} {installed_version}; "
            "no fixed version is published yet."
        )
    return summary[:_MAX_REMEDIATION_SUMMARY_CHARS]


_VALID_FIX_EFFORT = frozenset({"trivial", "low", "medium", "high"})
_VALID_CONFIDENCE = frozenset({"high", "medium", "low"})
_MAX_HTTP_EXCHANGE_IDS = 10
_MAX_HTTP_EXCHANGE_ID_CHARS = 128


def _validate_required_text(fields: dict[str, str]) -> list[str]:
    """Report every ``_REQUIRED_FIELDS`` entry that arrived blank."""
    return [
        msg for name, msg in _REQUIRED_FIELDS.items() if not str(fields.get(name) or "").strip()
    ]


def _normalize_http_exchange_ids(raw: Any) -> tuple[list[str] | None, list[str]]:
    """Return distinct proxy exchange ids in their original order."""
    if raw is None:
        return None, []
    if not isinstance(raw, list):
        return None, ["http_exchange_ids must be a list of proxy request ids"]

    normalized: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    for index, value in enumerate(raw):
        if not isinstance(value, str):
            errors.append(f"http_exchange_ids[{index}] must be a string")
            continue
        request_id = value.strip()
        if not request_id:
            errors.append(f"http_exchange_ids[{index}] cannot be empty")
            continue
        if len(request_id) > _MAX_HTTP_EXCHANGE_ID_CHARS:
            errors.append(
                f"http_exchange_ids[{index}] must be {_MAX_HTTP_EXCHANGE_ID_CHARS} "
                "characters or fewer"
            )
            continue
        if any(ord(char) < 0x21 or ord(char) > 0x7E for char in request_id):
            errors.append(f"http_exchange_ids[{index}] must contain only visible ASCII characters")
            continue
        if not request_id.isdigit():
            errors.append(f"http_exchange_ids[{index}] must be a numeric proxy request id")
            continue
        if request_id not in seen:
            seen.add(request_id)
            normalized.append(request_id)
            if len(normalized) > _MAX_HTTP_EXCHANGE_IDS:
                errors.append(
                    f"http_exchange_ids can contain at most "
                    f"{_MAX_HTTP_EXCHANGE_IDS} distinct request ids"
                )
                break
    return normalized, errors


_HTTP_EXCHANGE_UNVERIFIED_WARNING = (
    "http_exchange_ids were stored without verification because the proxy project did "
    "not respond in time. Ids that do not exist in the project will not render as evidence."
)


async def _verify_http_exchange_ids(
    ctx: RunContextWrapper,
    raw: Any,
) -> tuple[list[str] | None, list[str], str | None]:
    """Verify proxy exchange IDs against the current Caido project.

    IDs the project does not know are rejected. When the proxy itself cannot be
    queried the IDs are kept and a warning is returned instead: a slow or
    unreachable proxy must never strip evidence from a finding, and consumers
    resolve each id against the recorded traffic before rendering it.
    """
    request_ids, errors = _normalize_http_exchange_ids(raw)
    if request_ids is None or errors or not request_ids:
        return request_ids, errors, None

    try:
        existing_ids = await existing_request_ids(ctx, request_ids)
    except Exception:  # noqa: BLE001
        logger.warning(
            "Could not verify HTTP exchange IDs against the current Caido project",
            exc_info=True,
        )
        return request_ids, [], _HTTP_EXCHANGE_UNVERIFIED_WARNING

    missing_ids = [request_id for request_id in request_ids if request_id not in existing_ids]
    if missing_ids:
        return (
            None,
            [
                "http_exchange_ids do not exist in the current proxy project: "
                + ", ".join(missing_ids)
            ],
            None,
        )
    return request_ids, [], None


def _with_warning(result: dict[str, Any], warning: str | None) -> dict[str, Any]:
    if warning and result.get("success"):
        result["warning"] = warning
    return result


async def _checked_machine_evidence(
    ctx: RunContextWrapper, tags: list[str], request_ids: list[str]
) -> list[dict[str, Any]] | None:
    """Snapshot the cited proofs; ``None`` when the agent cited none."""
    if not tags and not request_ids:
        return None
    session = (as_mapping(ctx.context) or {}).get("sandbox_session")
    return await check_machine_evidence(session, tags, request_ids)


_REPLAY_CHECK_TIMEOUT_SECONDS = 10


async def _add_replay_exchanges(
    ctx: RunContextWrapper, base: list[str], machine_evidence: list[dict[str, Any]] | None
) -> list[str] | None:
    """``base`` plus the replays that prove verified ``diff_replay`` results, or ``None``."""

    async def known(ids: list[str]) -> set[str]:
        # Bounded: a slow proxy must not use up the report tool's own timeout.
        return await asyncio.wait_for(
            existing_request_ids(ctx, ids), timeout=_REPLAY_CHECK_TIMEOUT_SECONDS
        )

    return await with_replay_exchanges(
        base, machine_evidence, cap=_MAX_HTTP_EXCHANGE_IDS, known_ids=known
    )


def _stored_http_exchange_ids(report_id: str) -> list[str]:
    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return []
    for report in report_state.get_existing_vulnerabilities():
        if report.get("id") == report_id:
            return [str(i) for i in as_list(report.get("http_exchange_ids"))]
    return []


def _linked_to_coverage(
    ctx: RunContextWrapper,
    result: dict[str, Any],
    machine_evidence: list[dict[str, Any]] | None,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    if not (as_mapping(ctx.context) or {}).get("coverage_tools", True):
        return result
    try:
        return link_coverage(result, machine_evidence, agent_id=agent_id, agent_name=agent_name)
    except Exception:  # noqa: BLE001 - the report is filed; coverage links are best effort
        logger.warning("Could not link the report to the coverage ledger", exc_info=True)
        return result


def _with_evidence_note(
    result: dict[str, Any], machine_evidence: list[dict[str, Any]] | None
) -> dict[str, Any]:
    if machine_evidence and result.get("success"):
        result["machine_evidence"] = [
            {"kind": i["kind"], "ref": i["ref"], "status": i["status"]} for i in machine_evidence
        ]
        if note := unverified_note(machine_evidence):
            result["machine_evidence_note"] = note
    return result


def _validate_cvss_breakdown(breakdown: Any) -> list[str]:
    """Check the 8 CVSS metrics are all present with legal values."""
    if not isinstance(breakdown, dict) or not breakdown:
        return ["cvss_breakdown: must be an object with the 8 CVSS metrics"]
    return [
        f"Invalid {name}: {breakdown.get(name)}. Must be one of: {valid}"
        for name, valid in _CVSS_VALID.items()
        if breakdown.get(name) not in valid
    ]


def _validate_identifiers(
    cve: str | None, cwe: str | None
) -> tuple[str | None, str | None, list[str]]:
    """Normalize and validate the optional CVE / CWE identifiers."""
    errors: list[str] = []
    if cve:
        cve = _extract_cve(cve)
        cve_err = _validate_cve(cve)
        if cve_err:
            errors.append(cve_err)
    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)
    return cve, cwe, errors


def _validate_analysis_fields(
    *,
    counterevidence: str,
    confidence: str,
    confidence_rationale: str | None,
    severity_change_conditions: str,
) -> list[str]:
    """Validate the counterevidence / confidence closure metadata."""
    errors: list[str] = []
    if not str(counterevidence or "").strip():
        errors.append(
            "Counterevidence cannot be empty - state the strongest evidence against "
            "this finding, or what you checked and found none (e.g. 'no input "
            "validation, WAF, or authorization check found on this path')"
        )
    if not str(severity_change_conditions or "").strip():
        errors.append(
            "severity_change_conditions cannot be empty - state the one concrete piece "
            "of evidence that would raise or lower the severity"
        )
    if confidence not in _VALID_CONFIDENCE:
        errors.append(
            f"Invalid confidence: {confidence!r}. Must be one of: {sorted(_VALID_CONFIDENCE)}"
        )
    elif confidence != "high" and not str(confidence_rationale or "").strip():
        errors.append(
            "confidence_rationale is required when confidence is not 'high' - name the "
            "gap (e.g. static-only trace, unconfirmed reachability, no runtime access)"
        )
    return errors


def _validate_fix_verification(
    locations: list[dict[str, Any]] | None,
    fix_verification: str | None,
) -> list[str]:
    """Require a verification statement whenever an applyable fix is proposed."""
    if not locations or not any(loc.get("fix_after") for loc in locations):
        return []
    if str(fix_verification or "").strip():
        return []
    return [
        "fix_verification is REQUIRED when any code_location carries a 'fix_after' - "
        "a suggestion a reviewer can click to apply must be verified first. State, in "
        "order: (1) security closure - re-trace the source->sink path through the "
        "PATCHED code and say why it is now blocked; (2) bypass review - re-read the "
        "diff without your original rationale and name the equivalent sinks, sibling "
        "call sites, and alternate malicious input classes you checked; (3) preserved "
        "behavior - the legitimate inputs, APIs, and error semantics that still work; "
        "(4) how each was checked (executed vs. reasoned), naming any unrun check as "
        "an explicit gap. If you cannot make these statements, drop 'fix_after' and "
        "leave the location informational."
    ]


def _finding_class_of(report: dict[str, Any]) -> str:
    """Resolve the class of a stored finding.

    A finding filed before ``finding_class`` was persisted still carries the
    metadata of its class. A record with dependency metadata is a dependency
    finding even when the field is absent, so read the metadata before falling
    back to dynamic.
    """
    declared = str(report.get("finding_class") or "").lower()
    if declared:
        return declared
    if report.get("dependency_metadata"):
        return "dependency_cve"
    return "dynamic"


_UPDATE_TEXT_FIELDS = (
    "title",
    "description",
    "impact",
    "target",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "remediation_steps",
    "evidence",
    "assumptions",
    "counterevidence",
    "confidence_rationale",
    "severity_change_conditions",
    "endpoint",
    "method",
    "fix_verification",
    "fix_pr_body",
    "contextual_cvss_reasoning",
)


def _collect_update_changes(  # noqa: PLR0912
    fields: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Validate the fields a revision replaces and return them with any errors."""
    errors: list[str] = []
    changes: dict[str, Any] = {}

    for name in _UPDATE_TEXT_FIELDS:
        value = clean_optional(fields.get(name))
        if value is not None:
            changes[name] = value

    confidence = clean_optional(fields.get("confidence"))
    if confidence is not None:
        confidence = confidence.lower()
        if confidence not in _VALID_CONFIDENCE:
            errors.append(
                f"Invalid confidence: {confidence!r}. Must be one of: {sorted(_VALID_CONFIDENCE)}"
            )
        else:
            changes["confidence"] = confidence

    fix_effort = clean_optional(fields.get("fix_effort"))
    if fix_effort is not None:
        fix_effort = fix_effort.lower()
        if fix_effort not in _VALID_FIX_EFFORT:
            errors.append(
                f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
            )
        else:
            changes["fix_effort"] = fix_effort

    _apply_cvss_changes(fields, changes, errors)

    summary, summary_error = _clean_remediation_summary(fields.get("remediation_summary"))
    if summary_error:
        errors.append(summary_error)
    elif summary is not None:
        changes["remediation_summary"] = summary

    raw_locations = fields.get("code_locations")
    locations = _normalize_code_locations(raw_locations)
    if locations:
        errors.extend(_validate_code_locations(locations))
        errors.extend(_validate_fix_verification(locations, changes.get("fix_verification")))
        changes["code_locations"] = locations
    elif raw_locations:
        errors.append(
            "code_locations were dropped as unusable - every location needs a relative "
            "'file' and an integer 'start_line'"
        )

    cve, cwe, identifier_errors = _validate_identifiers(
        clean_optional(fields.get("cve")), clean_optional(fields.get("cwe"))
    )
    errors.extend(identifier_errors)
    if cve:
        changes["cve"] = cve
    if cwe:
        changes["cwe"] = cwe

    raw_http_exchange_ids = fields.get("http_exchange_ids")
    http_exchange_ids, http_exchange_errors = _normalize_http_exchange_ids(raw_http_exchange_ids)
    errors.extend(http_exchange_errors)
    if raw_http_exchange_ids is not None and not http_exchange_errors:
        changes["http_exchange_ids"] = http_exchange_ids or []

    _apply_proof_changes(fields, changes, errors)
    return changes, errors


def _apply_proof_changes(
    fields: dict[str, Any], changes: dict[str, Any], errors: list[str]
) -> None:
    """Grants and machine-checked evidence: each given list replaces the stored one."""
    raw_grants = fields.get("grants")
    grants, grant_errors = normalize_grants(raw_grants)
    errors.extend(grant_errors)
    if raw_grants is not None and not grant_errors:
        changes["grants"] = grants or []
    # Checked by the tool before this point.
    if isinstance(fields.get("machine_evidence"), list):
        changes["machine_evidence"] = fields["machine_evidence"]


# Evidence that only a dynamic finding carries. A dependency finding describes a
# package, not a request against an endpoint.
_DYNAMIC_ONLY_UPDATE_FIELDS = (
    "endpoint",
    "method",
    "poc_description",
    "poc_script_code",
    "http_exchange_ids",
    "grants",
    "machine_evidence",
    "cvss_rationale",
)

# A dependency finding is rated in the context of the codebase that pins it, and
# that rating is only shown with the reasoning behind it.
_DEPENDENCY_ONLY_UPDATE_FIELDS = ("contextual_cvss_reasoning",)


def _reject_cross_class_revision(
    report_id: str,
    matched_class: str,
    offending: list[str],
) -> dict[str, Any]:
    logger.info(
        "Revision of %s carries fields (%s) a %s finding does not hold; rejecting",
        report_id,
        ", ".join(offending),
        matched_class,
    )
    return {
        "success": False,
        "error": (
            f"Report '{report_id}' is a {matched_class} finding, so it cannot carry "
            f"{', '.join(offending)}. File your proof as its own vulnerability report "
            "instead of writing it onto this one."
        ),
        "report_id": report_id,
        "finding_class": matched_class,
        "rejected_fields": offending,
    }


def _rate_dependency_revision(
    report_id: str,
    matched: dict[str, Any],
    changes: dict[str, Any],
) -> dict[str, Any] | None:
    """Turn a replacement ``cvss_breakdown`` into the potential rating of a dependency.

    A dependency record stays informational; its optional potential rating
    (breakdown, vector, reasoning) lives inside ``dependency_metadata`` and
    never sets ``cvss``/``severity``. The package identity in that metadata is
    copied over untouched. A new breakdown needs its own reasoning. The
    reasoning alone can be corrected when the record already carries the
    breakdown it explains.
    """
    breakdown = changes.pop("cvss_breakdown", None)
    reasoning = changes.pop("contextual_cvss_reasoning", None)
    if breakdown is None and reasoning is None:
        return None

    metadata = dict(matched.get("dependency_metadata") or {})
    if breakdown is None and not metadata.get("contextual_cvss_breakdown"):
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "cvss_breakdown is required: this dependency finding carries no potential "
                "rating yet; pass cvss_breakdown together with contextual_cvss_reasoning"
            ],
            "report_id": report_id,
        }
    if reasoning is None:
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "contextual_cvss_reasoning is required: a dependency finding is re-rated "
                "with the cvss_breakdown observed in this codebase together with the "
                "reasoning a reader can check"
            ],
            "report_id": report_id,
        }

    if breakdown is not None:
        # The potential rating stays metadata; the finding remains informational.
        score, _, vector = _calculate_cvss(breakdown)
        metadata["contextual_cvss_breakdown"] = breakdown
        metadata["contextual_cvss_score"] = score
        metadata["contextual_cvss_vector"] = vector
    metadata["contextual_cvss_reasoning"] = reasoning[:_MAX_CONTEXTUAL_REASONING_CHARS]
    changes["dependency_metadata"] = metadata
    return None


def _fit_revision_to_class(
    report_state: ReportState,
    report_id: str,
    changes: dict[str, Any],
) -> dict[str, Any] | None:
    """Keep a revision inside the class of the finding it names.

    A finding keeps its class and the metadata that belongs to it. Writing an
    exploit onto a dependency record would leave it carrying a package pin next
    to a request against an endpoint, so the proof belongs in its own dynamic
    finding instead. A dependency finding stays informational; only its
    optional potential (contextual) rating can be revised.
    """
    matched = next(
        (r for r in report_state.get_existing_vulnerabilities() if r.get("id") == report_id),
        None,
    )
    if matched is None:
        return None

    matched_class = _finding_class_of(matched)
    foreign = (
        _DEPENDENCY_ONLY_UPDATE_FIELDS
        if matched_class == "dynamic"
        else _DYNAMIC_ONLY_UPDATE_FIELDS
    )
    offending = [name for name in foreign if name in changes]
    if offending:
        return _reject_cross_class_revision(report_id, matched_class, offending)
    if matched_class == "dynamic":
        return _rate_dynamic_revision(report_id, matched, changes)
    return _rate_dependency_revision(report_id, matched, changes)


def _grant_request_id_error(grants: list[dict[str, Any]], exchange_ids: list[str]) -> str | None:
    """A grant may only point at a request that is part of the finding's evidence."""
    missing = unreferenced_request_ids(grants, exchange_ids)
    if not missing:
        return None
    return (
        f"grants reference request ids that are not in http_exchange_ids: {', '.join(missing)}. "
        "Add the request to http_exchange_ids so it is verified with the evidence."
    )


def _merge_stored_machine_evidence(
    report_state: ReportState, report_id: str, changes: dict[str, Any]
) -> None:
    """New proofs add to the stored ones; a re-check never removes one already made."""
    if "machine_evidence" not in changes:
        return
    stored = [
        r.get("machine_evidence")
        for r in report_state.get_existing_vulnerabilities()
        if r.get("id") == report_id
    ]
    merged = merge_machine_evidence(stored[0] if stored else None, changes["machine_evidence"])
    if merged:
        changes["machine_evidence"] = merged
    else:
        del changes["machine_evidence"]


def _revision_grant_error(
    report_state: ReportState, report_id: str, changes: dict[str, Any]
) -> dict[str, Any] | None:
    """Keep the revised report's grants pointing at its own evidence."""
    if "grants" not in changes and "http_exchange_ids" not in changes:
        return None
    matched = next(
        (r for r in report_state.get_existing_vulnerabilities() if r.get("id") == report_id),
        None,
    )
    if matched is None:
        return None
    grants = [
        g for raw in as_list(changes.get("grants", matched.get("grants"))) if (g := as_mapping(raw))
    ]
    # Grants merged in from a same-root-cause location point at that location's evidence.
    sources = [changes.get("http_exchange_ids", matched.get("http_exchange_ids"))]
    sources.extend(
        loc.get("http_exchange_ids")
        for raw in as_list(matched.get("affected_locations"))
        if (loc := as_mapping(raw)) is not None
    )
    exchange_ids = [str(i) for source in sources for i in as_list(source)]
    error = _grant_request_id_error(grants, exchange_ids)
    if error is None:
        return None
    return {
        "success": False,
        "error": "Validation failed",
        "errors": [error],
        "report_id": report_id,
    }


def _read_revision(
    report_id: str, update_reason: str, fields: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return the changes a revision asks for, or the reason it cannot be acted on."""
    if not report_id or not str(update_reason or "").strip():
        missing = "report_id" if not report_id else "update_reason"
        return {}, {
            "success": False,
            "error": (
                f"{missing} cannot be empty - name the report you are revising and state "
                "what you learned that it does not yet carry"
            ),
        }

    changes, errors = _collect_update_changes(fields)
    if errors:
        return {}, {"success": False, "error": "Validation failed", "errors": errors}
    if not changes:
        return {}, {
            "success": False,
            "error": "No fields to update - pass at least one field you want to replace",
        }
    return changes, None


def _do_update(
    *,
    report_id: str,
    update_reason: str,
    fields: dict[str, Any],
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    """Apply an agent's own revision to a report it can name.

    Editing a finding is its own operation and the only way a filed finding
    changes. Deduplication never reaches this path: it only decides whether a
    new candidate is a finding already on file.
    """
    report_id = (report_id or "").strip()
    changes, rejection = _read_revision(report_id, update_reason, fields)
    if rejection is not None:
        return rejection

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
        }

    revision_error = _fit_revision_to_class(
        report_state, report_id, changes
    ) or _revision_grant_error(report_state, report_id, changes)
    if revision_error is not None:
        return revision_error
    _merge_stored_machine_evidence(report_state, report_id, changes)

    try:
        updated = report_state.update_vulnerability_report(
            report_id,
            changes,
            update_reason=update_reason,
            updated_by_agent_id=agent_id,
            updated_by_agent_name=agent_name,
        )
    except Exception as e:
        logger.exception("update_vulnerability_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to revise report '{report_id}': {e!s}. "
                "The report still carries its previous content; retry the update."
            ),
            "report_id": report_id,
        }
    if updated is None:
        known = [r.get("id") for r in report_state.get_existing_vulnerabilities()]
        if report_id not in known:
            error = f"Report with id '{report_id}' not found"
        else:
            error = f"Report '{report_id}' already says this - nothing in your update changes it"
        return {"success": False, "error": error, "report_id": report_id}

    logger.info(
        "Vulnerability report %s revised by its author: severity=%s cvss=%s fields=%s",
        report_id,
        updated.get("severity"),
        updated.get("cvss"),
        ", ".join(sorted(changes)),
    )
    return {
        "success": True,
        "action": "updated",
        "message": f"Report '{report_id}' now carries your revision. Do not file it again.",
        "report_id": report_id,
        "updated_fields": sorted(changes),
        "severity": updated.get("severity"),
        "cvss_score": updated.get("cvss"),
        "cvss_version": updated.get("cvss_version"),
        "cvss_vector": updated.get("cvss_vector"),
    }


def _do_delete(
    *,
    report_id: str,
    delete_reason: str,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    """Withdraw a report an agent filed and has since disproved.

    Deletion is for a finding that is not a vulnerability at all. A finding
    that is real but weaker than filed is revised, not deleted.
    """
    report_id = (report_id or "").strip()
    delete_reason = (delete_reason or "").strip()
    if not report_id or not delete_reason:
        missing = "report_id" if not report_id else "delete_reason"
        return {
            "success": False,
            "error": (
                f"{missing} cannot be empty - name the report you are withdrawing and state "
                "what disproved it"
            ),
        }

    from strix.report.state import ReportRollbackError, get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
        }

    try:
        deleted = report_state.delete_vulnerability_report(
            report_id,
            delete_reason=delete_reason,
            deleted_by_agent_id=agent_id,
            deleted_by_agent_name=agent_name,
        )
    except Exception as e:
        logger.exception("delete_vulnerability_report persistence failed")
        if isinstance(e, ReportRollbackError):
            outcome = (
                f"{e.cause!s}. The report is still on file, but its on-disk indexes could "
                "not be rewritten and may be stale until the next report is saved"
            )
        else:
            outcome = f"{e!s}. The report is still on file"
        return {
            "success": False,
            "error": f"Failed to delete report '{report_id}': {outcome}; retry the deletion.",
            "report_id": report_id,
        }
    if deleted is None:
        return {
            "success": False,
            "error": f"Report with id '{report_id}' not found",
            "report_id": report_id,
        }

    logger.info(
        "Vulnerability report %s deleted by %s: %s",
        report_id,
        agent_name or agent_id or "an agent",
        delete_reason[:200],
    )
    return {
        "success": True,
        "action": "deleted",
        "message": (
            f"Report '{report_id}' ({deleted.get('title')}) is withdrawn and no longer "
            "counts as a finding of this scan. Do not file it again unless new evidence "
            "proves it."
        ),
        "report_id": report_id,
        "title": deleted.get("title"),
        "severity": deleted.get("severity"),
    }


_AFFECTED_LOCATION_FIELDS = (
    "title",
    "severity",
    "cvss",
    "endpoint",
    "method",
    "target",
    "evidence",
)
_MAX_AFFECTED_LOCATIONS = 50


def _location_key(location: dict[str, Any]) -> tuple[str, str, str]:
    from strix.report.dedupe import normalize_endpoint

    return (
        str(location.get("method") or "").strip().upper(),
        normalize_endpoint(location.get("endpoint")),
        str(location.get("target") or "").strip().lower().rstrip("/"),
    )


def _merge_refusal(existing: dict[str, Any], report_fields: dict[str, Any]) -> str | None:
    """Why the candidate must stay its own finding instead of merging, or ``None``."""
    if str(existing.get("finding_class") or "dynamic") != "dynamic":
        # Merging is for one flaw seen at several endpoints; a dependency or other
        # class of finding keeps its own report.
        return "only dynamic findings take affected locations"
    if len(as_list(existing.get("affected_locations"))) >= _MAX_AFFECTED_LOCATIONS:
        return f"the report already lists {_MAX_AFFECTED_LOCATIONS} locations"
    ours = _SEVERITY_ORDER.get(str(report_fields.get("severity") or "").lower())
    theirs = _SEVERITY_ORDER.get(str(existing.get("severity") or "").lower())
    if ours is None or theirs is None:
        return "the severity of one of the two findings is unknown"
    if ours < theirs:
        # A worse location must stay visible at its own severity, not inside a
        # milder finding.
        return "the new location is more severe than the existing finding"
    return None


def _merge_affected_location(
    report_state: ReportState,
    dedupe: dict[str, Any],
    report_fields: dict[str, Any],
    *,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any] | None:
    """Add the candidate to an existing report that shares its root cause.

    One flaw found at several endpoints is one finding with several affected
    locations, not several findings. Returns the tool result, or ``None`` when
    the report cannot take the location (then the caller files it as new).
    """
    report_id = str(dedupe.get("duplicate_id") or "")
    existing = next(
        (r for r in report_state.get_existing_vulnerabilities() if r.get("id") == report_id),
        None,
    )
    refusal = (
        "the report no longer exists"
        if existing is None
        else _merge_refusal(existing, report_fields)
    )
    if existing is None or refusal is not None:
        logger.info("Same-root-cause verdict for %s not merged: %s", report_id, refusal)
        return None
    locations = [
        loc for raw in as_list(existing.get("affected_locations")) if (loc := as_mapping(raw))
    ]

    location: dict[str, Any] = {
        key: report_fields[key] for key in _AFFECTED_LOCATION_FIELDS if report_fields.get(key)
    }
    if isinstance(location.get("evidence"), str):
        location["evidence"] = location["evidence"][:2000]
    if report_fields.get("code_locations"):
        location["code_locations"] = report_fields["code_locations"]
    if report_fields.get("http_exchange_ids"):
        location["http_exchange_ids"] = report_fields["http_exchange_ids"]

    key = _location_key(location)
    if key == _location_key(existing) or any(_location_key(loc) == key for loc in locations):
        return {
            "success": True,
            "merged_into": report_id,
            "already_listed": True,
            "message": (
                f"This location is already listed on '{existing.get('title', report_id)}' "
                f"(id={report_id}). Nothing was added. Do not file it again."
            ),
        }

    where = " ".join(
        str(location[key]) for key in ("method", "endpoint") if location.get(key)
    ) or str(location.get("target") or "another location")
    merged_fields: dict[str, Any] = {"affected_locations": [*locations, location]}
    if report_fields.get("grants"):
        merged_fields["grants"] = merge_grants(existing.get("grants"), report_fields["grants"])
    if report_fields.get("machine_evidence"):
        merged_fields["machine_evidence"] = merge_machine_evidence(
            existing.get("machine_evidence"), report_fields["machine_evidence"]
        )
    updated = report_state.update_vulnerability_report(
        report_id,
        merged_fields,
        update_reason=" ".join(
            f"Same root cause found at {where}: {dedupe.get('reason', '')}".split()
        )[:500],
        updated_by_agent_id=agent_id,
        updated_by_agent_name=agent_name,
    )
    if updated is None:
        logger.warning("Merging into %s changed nothing; filing as a new finding", report_id)
        return None
    return {
        "success": True,
        "merged_into": report_id,
        "message": (
            f"Same root cause as '{existing.get('title', report_id)}' (id={report_id}). "
            f"{where} was added to that report as an affected location instead of filed "
            "as a new finding. Do not file it again."
        ),
        "reason": dedupe.get("reason", ""),
        "affected_location_count": len(locations) + 1,
    }


def _dedupe_verdict_result(
    report_state: ReportState,
    dedupe: dict[str, Any],
    existing: list[dict[str, Any]],
    report_fields: dict[str, Any],
    *,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any] | None:
    """The tool result when the dedupe verdict settles the call, else ``None``."""
    if dedupe.get("same_root_cause"):
        return _merge_affected_location(
            report_state, dedupe, report_fields, agent_id=agent_id, agent_name=agent_name
        )
    if not dedupe.get("is_duplicate"):
        return None
    duplicate_id = str(dedupe.get("duplicate_id") or "")
    duplicate_title = next(
        (r.get("title", "Unknown") for r in existing if r.get("id") == duplicate_id),
        "",
    )
    return {
        "success": False,
        "error": (
            f"Potential duplicate of '{duplicate_title}' "
            f"(id={duplicate_id[:8]}...) — do not re-report the same vulnerability"
        ),
        "duplicate_of": duplicate_id,
        "duplicate_title": duplicate_title,
        "confidence": dedupe.get("confidence", 0.0),
        "reason": dedupe.get("reason", ""),
    }


async def _check_duplicate_of_filed(
    report_state: ReportState, candidate: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The duplicate verdict against every filed report, and those reports.

    Reports filed while a check ran are checked too. The caller must insert
    before its next ``await``, or two agents filing the same finding at once
    could both pass.
    """
    from strix.report.dedupe import check_duplicate

    checked: set[Any] = set()
    dedupe: dict[str, Any] = {}
    same_root_cause: dict[str, Any] | None = None
    while True:
        existing = report_state.get_existing_vulnerabilities()
        unchecked = [r for r in existing if r.get("id") not in checked]
        if not unchecked:
            return same_root_cause or dedupe, existing
        dedupe = await check_duplicate(candidate, unchecked)
        if dedupe.get("is_duplicate"):
            return dedupe, existing
        if dedupe.get("same_root_cause"):
            # A shared root cause merges; a true duplicate among reports filed
            # meanwhile still wins, so keep checking those.
            same_root_cause = same_root_cause or dedupe
            checked.update(r.get("id") for r in unchecked)
            continue
        checked.update(r.get("id") for r in unchecked)


async def _do_create(
    *,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_breakdown: dict[str, str] | None,
    endpoint: str | None,
    method: str | None,
    cve: str | None,
    cwe: str | None,
    code_locations: list[dict[str, Any]] | None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    cvss4_vector: str | None = None,
    grants: list[dict[str, Any]] | None = None,
    cvss_rationale: dict[str, str] | None = None,
    remediation_summary: str | None = None,
    machine_evidence: list[dict[str, Any]] | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = _validate_required_text(
        {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "remediation_steps": remediation_steps,
            "evidence": evidence,
            "assumptions": assumptions,
        }
    )

    confidence = (confidence or "").strip().lower()
    errors.extend(
        _validate_analysis_fields(
            counterevidence=counterevidence,
            confidence=confidence,
            confidence_rationale=confidence_rationale,
            severity_change_conditions=severity_change_conditions,
        )
    )

    fix_effort = (fix_effort or "").strip().lower()
    if fix_effort not in _VALID_FIX_EFFORT:
        errors.append(
            f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
        )

    remediation_summary, summary_error = _clean_remediation_summary(remediation_summary)
    if summary_error:
        errors.append(summary_error)
    cvss_version = get_cvss_version()
    cvss4, rationale, cvss_errors = _read_cvss_inputs(
        cvss_version, cvss_breakdown, cvss4_vector, cvss_rationale
    )
    errors.extend(cvss_errors)

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    errors.extend(_validate_fix_verification(parsed_locations, fix_verification))
    cve, cwe, identifier_errors = _validate_identifiers(cve, cwe)
    errors.extend(identifier_errors)
    normalized_http_exchange_ids, http_exchange_errors = _normalize_http_exchange_ids(
        http_exchange_ids
    )
    errors.extend(http_exchange_errors)
    normalized_grants, grant_errors = normalize_grants(grants)
    errors.extend(grant_errors)
    if normalized_grants and (
        grant_id_error := _grant_request_id_error(
            normalized_grants, normalized_http_exchange_ids or []
        )
    ):
        errors.append(grant_id_error)

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        cvss_score, severity, cvss_vector = _primary_rating(cvss_version, cvss_breakdown, cvss4)
    except ValueError as exc:
        return {"success": False, "error": "Validation failed", "errors": [str(exc)]}

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; vulnerability report not persisted")
            return {
                "success": True,
                "message": f"Vulnerability report '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        candidate = {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "endpoint": endpoint,
            "method": method,
            "cve": cve,
        }
        report_fields: dict[str, Any] = {
            "title": title,
            "description": description,
            "severity": severity,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "remediation_steps": remediation_steps,
            "remediation_summary": remediation_summary,
            "evidence": evidence,
            "assumptions": assumptions,
            "counterevidence": counterevidence,
            "confidence": confidence,
            "confidence_rationale": confidence_rationale,
            "severity_change_conditions": severity_change_conditions,
            "fix_effort": fix_effort,
            "cvss": cvss_score,
            "cvss_version": cvss_version,
            "cvss_vector": cvss_vector,
            "cvss_rationale": rationale,
            "cvss_breakdown": cvss_breakdown,
            "cvss4": cvss4,
            "endpoint": endpoint,
            "method": method,
            "cve": cve,
            "cwe": cwe,
            "code_locations": parsed_locations,
            "fix_verification": fix_verification,
            "fix_pr_body": fix_pr_body,
            "http_exchange_ids": normalized_http_exchange_ids,
            "grants": normalized_grants,
            "machine_evidence": machine_evidence or None,
        }

        dedupe, existing = await _check_duplicate_of_filed(report_state, candidate)
        verdict = _dedupe_verdict_result(
            report_state,
            dedupe,
            existing,
            report_fields,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
        if verdict is not None:
            return verdict

        report_id = report_state.add_vulnerability_report(
            **report_fields,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
    except Exception as e:
        logger.exception("create_vulnerability_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to create vulnerability report: {e!s}. "
                "The finding was not stored; file it again."
            ),
        }
    else:
        logger.info(
            "Vulnerability report created: id=%s severity=%s cvss=%.1f title=%s",
            report_id,
            severity,
            cvss_score,
            title,
        )
        created: dict[str, Any] = {
            "success": True,
            "message": f"Vulnerability report '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cvss_score": cvss_score,
            "cvss_version": cvss_version,
            "cvss_vector": cvss_vector,
        }
        hint = _grants_hint(cwe, title, normalized_grants)
        if hint:
            created["grants_hint"] = hint
        linked = _link_dependency_records_safely(report_state, report_id, cve, agent_id, agent_name)
        if linked:
            created["related_dependency_ids"] = linked
        return created


def _dynamic_findings_for_cve(report_state: ReportState, cve: str | None) -> list[str]:
    wanted = (cve or "").strip().upper()
    if not wanted:
        return []
    return [
        str(record["id"])
        for record in report_state.get_existing_vulnerabilities()
        if _finding_class_of(record) == "dynamic"
        and str(record.get("cve") or "").strip().upper() == wanted
    ]


def _link_dependency_records_safely(
    report_state: ReportState,
    report_id: str,
    cve: str | None,
    agent_id: str | None,
    agent_name: str | None,
) -> list[str]:
    try:
        return _link_dependency_records(report_state, report_id, cve, agent_id, agent_name)
    except Exception:
        # The finding is stored; a failed back-link must not make the agent refile it.
        logger.exception("could not link dependency records to %s", report_id)
        return []


def _link_dependency_records(
    report_state: ReportState,
    report_id: str,
    cve: str | None,
    agent_id: Any,
    agent_name: Any,
) -> list[str]:
    """Point informational dependency records of this CVE at the finding that proves it.

    The dependency record keeps the package, version and upgrade path; the new
    dynamic finding carries the exploit and the real rating.
    """
    wanted = (cve or "").strip().upper()
    if not wanted:
        return []
    linked: list[str] = []
    for record in report_state.get_existing_vulnerabilities():
        if _finding_class_of(record) != "dependency_cve":
            continue
        if str(record.get("cve") or "").strip().upper() != wanted:
            continue
        metadata = dict(record.get("dependency_metadata") or {})
        proven = [i for i in metadata.get("demonstrated_by") or [] if isinstance(i, str)]
        if report_id not in proven:
            metadata["demonstrated_by"] = [*proven, report_id]
            report_state.update_vulnerability_report(
                record["id"],
                {"dependency_metadata": metadata},
                update_reason=f"Exploitation demonstrated in finding {report_id}",
                updated_by_agent_id=agent_id if isinstance(agent_id, str) else None,
                updated_by_agent_name=agent_name if isinstance(agent_name, str) else None,
            )
        linked.append(str(record["id"]))
    return linked


def _caller_identity(ctx: RunContextWrapper) -> tuple[str | None, str | None]:
    """Return the (agent_id, agent_name) of the agent invoking this tool."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    raw_agent_id = inner.get("agent_id")
    agent_id = raw_agent_id if isinstance(raw_agent_id, str) else None
    agent_name: str | None = None
    coordinator = inner.get("coordinator")
    if agent_id is not None and coordinator is not None:
        names = getattr(coordinator, "names", {})
        if isinstance(names, dict):
            raw_agent_name = names.get(agent_id)
            agent_name = raw_agent_name if isinstance(raw_agent_name, str) else None
    return agent_id, agent_name


@function_tool(timeout=180, strict_mode=False)
async def create_vulnerability_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    remediation_summary: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_rationale: dict[str, str],
    cvss_breakdown: dict[str, str] | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    cvss4_vector: str | None = None,
    grants: list[dict[str, Any]] | None = None,
    oast_tags: list[str] | None = None,
    authz_request_ids: list[str] | None = None,
) -> str:
    """File a vulnerability report — one report per fully-verified finding.

    **When to file**: you have a concrete vulnerability with a working
    proof-of-concept. Set ``confidence`` to what the proof supports; a
    finding you could not fully execute is filed at ``medium`` or ``low``
    with the gap named in ``confidence_rationale``, not held back.

    **When NOT to file**:

    - General security observations without a specific vulnerability.
    - Suspicions you haven't confirmed with a PoC.
    - Tracking multiple vulnerabilities at once — one report per vuln.
    - Re-reporting something you (or another agent) already filed.
    - Known-CVE dependency / supply-chain findings that can't be
      dynamically PoC'd — a vulnerable dependency version pinned in a
      lockfile/manifest that matches a published advisory. File those
      with ``create_dependency_report`` instead, never with this tool.

    **Reporting and severity gate**:

    - A reachable endpoint, unusual response, weak configuration, or
      reconnaissance artifact is not by itself a vulnerability. File a
      report only when the PoC demonstrates an unauthorized security
      consequence or a realistic, fully validated path to one.
    - Score only the reasonable final impact supported by the PoC. Do
      not score speculative pivots or consequences that require another
      unverified vulnerability.
    - Network reachability and missing authentication affect
      exploitability; neither creates Confidentiality, Integrity, or
      Availability impact by itself.
    - Public metadata, internal-looking names or addresses, software
      versions, intended client-side code, and source maps without
      secrets or restricted source normally have ``C:N``.
    - Configuration and transport observations require a realistic
      attacker-controlled exploit and direct security impact. Client
      errors, compatibility issues, fingerprinting, and attack-surface
      discovery alone should not be filed as vulnerabilities.
    - Before filing, verify that the impact narrative, PoC, and every
      non-None CVSS impact metric describe the same demonstrated
      consequence. When evidence is incomplete, lower the metric or
      continue validation; never choose a higher value "to be safe."

    Automatic LLM-based **deduplication** rejects a report that duplicates
    an existing finding at the same location (``duplicate_of``): do NOT
    retry, move on to other areas. The same root cause at another
    endpoint is merged into that finding as an affected location
    (``merged_into``): that is a success, do not file it again. When you
    have learned something a filed finding does not yet carry, revise that
    finding with ``update_vulnerability_report`` instead of filing this
    report again.

    **Counterevidence pass (required before filing)**: actively build the
    strongest case that this finding is NOT exploitable, or less severe
    than you think — then record the result in ``counterevidence``, set
    ``confidence`` honestly, and state what would move the severity in
    ``severity_change_conditions``. These three fields are mandatory and
    validated. A finding you could not execute is at best
    ``confidence: medium``, with the gap named in
    ``confidence_rationale``.

    **Report output rules** (this content may be rendered into generated
    reports):

    - No internal/system details: never mention paths like
      ``/workspace``, internal tools, agents, sandboxes, models, system
      prompts, internal errors / stack traces, or tester environment.
      Never leak internal identifiers (proxy request IDs, internal
      report IDs) into any field.
    - Tone: formal, objective, third-person, vendor-neutral, concise.
      Avoid internal-guidance headings like "QUICK", "Approach", or
      "Techniques" that read like an engineering runbook rather than a
      client deliverable.
    - **Use markdown in every text field**: ``**bold**`` for emphasis,
      ``inline code`` for identifiers/values/parameters, and
      language-tagged fenced code blocks for any code/payload/HTTP
      excerpt. Never leave code bare/unformatted. When referencing a
      file, annotate the opening fence with
      ``title=app.py startLineNumber=42 endLineNumber=50`` after the language.
    - Field discipline: ``poc_description`` is steps only — NO code (all
      code goes in ``poc_script_code``); ``remediation_steps`` is prose
      only — NO code/diffs (code fixes go in ``code_locations``).
    - Numbered steps allowed only in PoC and Remediation sections.
    - Avoid hedging language; be precise and non-vague.
    - Follow a standard pentest report structure across the fields:
      (1) overview (``description``), (2) severity & CVSS vector
      (``cvss4_vector`` / ``cvss_breakdown`` with ``cvss_rationale``),
      (3) affected asset(s) (``target`` / ``endpoint``),
      (4) technical details (``technical_analysis``),
      (5) proof of concept (``poc_description`` + ``poc_script_code``),
      (6) impact (``impact``), (7) evidence (``evidence``), and
      (8) remediation (``remediation_steps``).

    **White-box requirement**: when source is available, you MUST
    populate ``code_locations``. See the ``code_locations`` arg below
    for the full rules around ``fix_before`` / ``fix_after``,
    multi-part fixes, and informational-vs-actionable entries.

    **CVSS version**: the scan rates findings with CVSS 4.0 unless the user
    chose 3.1 (the CVSS VERSION section of your instructions says which).
    The score and severity are always computed from that version's vector;
    you never set them. For 4.0 pass ``cvss4_vector``; for 3.1 pass
    ``cvss_breakdown``. The other version's vector is optional.

    **CVSS rationale** (``cvss_rationale``) is required: an object with one
    short reason per base metric of the scan's version, keyed by the
    metric's abbreviation, naming what in the proof of concept set it::

        {
            "AV": "exploited over the internet against the public API",
            "AC": "a single request, no race or target-specific setup",
            "AT": "no precondition beyond reaching the endpoint",
            "PR": "any self-registered account works",
            "UI": "no victim action needed",
            "VC": "read every customer's orders and addresses",
            "VI": "could not modify data through this flaw",
            "VA": "no effect on availability observed",
            "SC": "no other system's data reached",
            "SI": "no other system modified",
            "SA": "no other system affected"
        }

    For 3.1 the keys are ``AV``, ``AC``, ``PR``, ``UI``, ``S``, ``C``,
    ``I`` and ``A``.

    **CVSS 4.0 vector** (``cvss4_vector``) is the base vector string with
    all 11 metrics: ``AV`` (N/A/L/P), ``AC`` (L/H), ``AT`` (attack
    requirements: N none / P present, such as a race or a specific
    deployment setting), ``PR`` (N/L/H), ``UI`` (N none / P passive /
    A active victim action), ``VC``/``VI``/``VA`` (H/L/N impact on the
    vulnerable system) and ``SC``/``SI``/``SA`` (H/L/N impact on
    subsequent systems). 4.0 has no Scope metric: impact that crosses into
    a component under a different security authority goes in
    ``SC``/``SI``/``SA``; otherwise they are ``N``. The impact rules below
    apply to ``VC``/``VI``/``VA`` as they do to ``C``/``I``/``A``.

    **CVSS 3.1 breakdown** is an object with all 8 metrics (each a single
    uppercase letter):

    - ``attack_vector``: ``N`` (Network), ``A`` (Adjacent), ``L``
      (Local), ``P`` (Physical)
    - ``attack_complexity``: ``L`` / ``H``
    - ``privileges_required``: ``N`` / ``L`` / ``H``
    - ``user_interaction``: ``N`` / ``R``
    - ``scope``: ``U`` (Unchanged) / ``C`` (Changed)
    - ``confidentiality`` / ``integrity`` / ``availability``: ``N`` /
      ``L`` / ``H``

    Derive the vector from the demonstrated attack, not the finding
    category or a scanner/template severity:

    - ``C:L`` requires actual access to some restricted information.
      Reconnaissance value alone is ``C:N``. ``C:H`` requires total
      disclosure or limited disclosure with a direct serious impact,
      such as a usable administrator credential or private key.
    - ``I:L`` requires demonstrated unauthorized, limited modification;
      ``I:H`` requires total or directly serious modification. Otherwise
      use ``I:N``.
    - ``A:L`` requires demonstrated performance degradation or service
      interruption; ``A:H`` requires complete or directly serious
      denial of the affected service. Otherwise use ``A:N``.
    - Use ``S:C`` only when exploitation demonstrably crosses into a
      component governed by a different security authority. A separate
      backend, downstream effect, or third-party name is insufficient.

    Example::

        {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "H",
            "availability": "H"
        }

    **CVSS calibration** — score the weakness you actually proved, not a
    hypothetical worst case. Most over-rating comes from these mistakes:

    - **Don't presuppose a separate compromise.** If exploitation
      requires the attacker to already hold a victim secret (a stolen
      session cookie/token, a leaked one-time link, intercepted traffic),
      that acquisition is not free. Do not score it as
      ``privileges_required:N`` with ``attack_complexity:L`` as if
      directly reachable, and do not rate a replay-of-captured-secret
      issue High/Critical unless the *same* finding demonstrates a
      concrete way to obtain that secret. Issues like a session that
      survives logout or a replayable link are session-management /
      defense-in-depth weaknesses — usually Low/Medium on their own.
    - **Reserve ``H`` impact for demonstrated broad impact.** ``C:H`` /
      ``I:H`` require proof of wide or systemic read/write. A single
      user's data, a read-only information leak, or merely confirming
      that an account / domain / software version *exists* (enumeration)
      is ``C:L`` (often ``I:N``) — not ``C:H``.
    - **Model required position and interaction honestly.** An
      adversary-in-the-middle prerequisite (e.g. cleartext transmission)
      or a required victim action is not guaranteed — reflect it in
      ``attack_complexity`` / ``user_interaction`` instead of assuming the
      ideal condition always holds.

    **CVE / CWE rules**: pass the bare ID only (``CVE-2024-1234``,
    ``CWE-89``) — no name, no parenthetical. Be 100% certain; if
    unsure, use ``web_search`` to verify the ID before passing, or omit
    the field entirely. Always prefer the most specific child CWE over
    a broad parent (CWE-89 not CWE-74; CWE-78 not CWE-77). Do NOT use
    broad/parent CWEs like CWE-74, CWE-20, CWE-200, CWE-284, or
    CWE-693.

    Common CWE references (use the ID only — names are listed here
    just for your lookup):

    - **Injection**: CWE-79 XSS, CWE-89 SQLi, CWE-78 OS Command
      Injection, CWE-94 Code Injection, CWE-77 Command Injection.
    - **Auth / Access**: CWE-287 Improper Authentication, CWE-862
      Missing Authorization, CWE-863 Incorrect Authorization, CWE-306
      Missing Auth for Critical Function, CWE-639 Authz Bypass via
      User-Controlled Key.
    - **Web**: CWE-352 CSRF, CWE-918 SSRF, CWE-601 Open Redirect,
      CWE-434 Unrestricted File Upload.
    - **Memory**: CWE-787 OOB Write, CWE-125 OOB Read, CWE-416 UAF,
      CWE-120 Classic Buffer Overflow.
    - **Data**: CWE-502 Deserialization of Untrusted Data, CWE-22
      Path Traversal, CWE-611 XXE.
    - **Crypto / Config**: CWE-798 Hard-coded Credentials, CWE-327
      Broken / Risky Crypto, CWE-311 Missing Encryption, CWE-916 Weak
      Password Hashing.

    Example (abbreviated — mirror this structure)::

        title: "Reflected XSS in /search q parameter"
        description:
            The **`q`** parameter of `/search` reflects user input into
            the HTML response without encoding, allowing script
            injection.
        technical_analysis:
            The handler interpolates `q` directly into the page body:

            ```python title=views.py startLineNumber=42 endLineNumber=44
            html = f"<h2>Results for {q}</h2>"
            return HttpResponse(html)
            ```

            No output encoding is applied, so `<script>` executes.
        poc_description:
            1. Navigate to `/search?q=<payload>`.
            2. Observe the payload executes in the victim's browser.
        poc_script_code:
            ```
            GET /search?q=<script>alert(document.domain)</script>
            ```
        evidence:
            Response echoes the payload verbatim:

            ```html
            <h2>Results for <script>alert(document.domain)</script></h2>
            ```
        assumptions:
            Assumes a victim can be induced to open a crafted link.
        remediation_steps:
            Context-encode all user input rendered into HTML; prefer the
            template engine's auto-escaping over string interpolation.
        counterevidence:
            No output encoding, CSP, or WAF observed on this response;
            payload executed in a current browser. The parameter is
            reflected on an unauthenticated route, so no privileged
            position is required.
        confidence: "high"
        severity_change_conditions:
            A restrictive CSP that blocks inline script execution would
            reduce impact and lower the severity.
        fix_effort: "low"

    Nice to have: for code findings, if the checkout has git history, a quick
    ``git blame`` (quote the paths) on the vulnerable line is worth weaving into
    ``technical_analysis`` — who last touched it, when, and in which commit, as
    part of the prose, not a separate section. Skip it if the line is
    uncommitted or the command fails.

    Args:
        title: Specific finding title (e.g.
            ``"SQL Injection in /api/users login parameter"``). Don't
            include the CVE number in the title.
        description: Concise, non-technical TL;DR of the vulnerability
            (1-3 sentences) — it appears first in the report. Deep
            technical detail and root-cause analysis belong in
            ``technical_analysis``, not here.
        impact: The unauthorized result demonstrated by the PoC, the
            affected data or operation, and its scope. Keep plausible
            but unverified follow-on risks separate; do not use them to
            set CVSS metrics.
        target: Affected URL / domain / repository.
        technical_analysis: The mechanism and root cause.
        poc_description: Step-by-step reproduction (steps only, no code).
        poc_script_code: Working PoC (Python preferred).
        remediation_steps: Specific, actionable fix (prose, no code).
        remediation_summary: REQUIRED. One sentence (at most 300
            characters) naming the fix, for the report's overview table,
            e.g. "Bind the search term as a query parameter instead of
            concatenating it into SQL." Written in the report language.
        evidence: Concrete proof the issue is real and exploitable —
            request/response excerpts, observed behavior, tool output.
            Use fenced code blocks; no internal identifiers/paths.
        assumptions: Short note on the assumptions/prerequisites that
            make this finding impactful or exploitable (e.g. "assumes an
            authenticated low-privilege user").
        counterevidence: REQUIRED. The strongest case *against* this
            finding, after actively looking for it — the guard you might
            have missed, the deployment constraint, the precondition. If
            you genuinely found nothing, say what you checked (e.g. "no
            input validation, WAF, or authorization check found on this
            path; tested authenticated and unauthenticated"), not just
            "none". A generic trust claim ("the framework escapes this")
            is not counterevidence unless you confirmed that specific
            call in this context.
        confidence: REQUIRED. Your calibrated confidence that this is a
            real, exploitable issue: ``high`` (working PoC against the
            live target, or a complete reachable source→sink trace),
            ``medium`` (strong static evidence you could not fully
            execute), or ``low`` (plausible with a material unresolved
            gap). Do not inflate — an accurate ``medium`` is more useful
            than a ``high`` that fails triage.
        confidence_rationale: Required when ``confidence`` is not
            ``high``. Name the specific gap (e.g. "static-only trace,
            could not stand up the service to reproduce"; "reachability
            of this route from unauthenticated traffic unconfirmed").
        severity_change_conditions: REQUIRED. One concrete sentence on
            what single piece of additional evidence would raise or
            lower the severity (e.g. "confirmation this route is exposed
            to unauthenticated internet traffic would raise this to
            critical").
        fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``.
        cvss_rationale: REQUIRED. One reason per base metric of the scan's
            CVSS version, per the format above.
        cvss_breakdown: CVSS 3.1 8-metric object per the format above.
            Required when the scan rates with 3.1, optional otherwise.
        cvss4_vector: CVSS 4.0 base vector, e.g. ``CVSS:4.0/AV:N/AC:L/AT:N/
            PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N``. Required when the scan
            rates with 4.0 (the default), optional otherwise.
        endpoint: API path / Git path (e.g. ``/api/login``).
        method: HTTP method when relevant.
        cve: ``CVE-YYYY-NNNNN`` if certain, else omit.
        cwe: ``CWE-NNN`` (most specific child) if certain, else omit.
        http_exchange_ids: Proxy request IDs that prove this finding.
            Copy these IDs from ``list_requests`` or ``view_request``.
            For a finding validated over HTTP, capture and inspect the
            supporting exchanges and include their IDs here before filing.
            Include relevant baseline/control requests as well as the exploit.
            Omit only when the finding has no captured HTTP evidence (for
            example a static-only code finding). Never invent IDs or drop
            them to bypass a verification error; retry the capture instead.
            If the result carries a ``warning`` that the IDs were not
            stored, the finding is filed without them: attach them with
            ``update_vulnerability_report`` once the proxy responds.
            Keep IDs out of ``evidence`` and all other report text.
        code_locations: White-box findings — list of location objects.
            **How ``fix_before`` / ``fix_after`` work**: they're used as
            literal GitHub/GitLab PR suggestion blocks. When a reviewer
            accepts the suggestion, the platform replaces the **exact
            lines from ``start_line`` to ``end_line``** with
            ``fix_after``. Therefore:

            1. ``fix_before`` must be a **VERBATIM** copy of the source
               at those lines — same whitespace, indentation, line
               breaks. If it doesn't match character-for-character, the
               suggestion will corrupt the code when accepted.
            2. ``fix_after`` is the COMPLETE replacement for that
               entire block (may be more or fewer lines).
            3. ``start_line`` / ``end_line`` must precisely cover the
               lines in ``fix_before`` — no more, no less.

            **Multi-part fixes**: many fixes touch multiple
            non-contiguous parts of a file (e.g. add an import at the
            top AND change code lower down). Since each
            ``fix_before`` / ``fix_after`` pair covers ONE contiguous
            block, create **separate location entries** for each
            non-contiguous part. Use ``label`` to describe each part's
            role (``"Add escape helper import"``, ``"Sanitize input
            before SQL"``). Order primary fix first, supporting
            changes (imports, config) after.

            **Informational vs actionable**:
            - With ``fix_before`` / ``fix_after``: actionable fix
              (renders as a PR suggestion block).
            - Without them: informational context (e.g. showing the
              source of tainted data, or a sink that doesn't need
              direct editing).

            **Per-location fields**:
            - ``file`` (REQUIRED): path **relative** to repo root. No
              leading slash, no ``..``, no ``/workspace/`` prefix.
              Right: ``"src/db/queries.ts"``. Wrong:
              ``"/workspace/repo/src/db/queries.ts"``, ``"./src/x.py"``,
              ``"../../etc/passwd"``.
            - ``start_line`` (REQUIRED): 1-based; positive integer.
              Verify against the actual file — do NOT guess.
            - ``end_line`` (REQUIRED): 1-based; ``>= start_line``.
              Only equal to ``start_line`` when the block truly is one
              line.
            - ``snippet`` (optional): verbatim source at this range.
            - ``label`` (optional): short role description; especially
              important for multi-part fixes.
            - ``fix_before`` (optional): verbatim copy of the
              vulnerable code, lines ``start_line``-``end_line``.
            - ``fix_after`` (optional): complete replacement for that
              block; syntactically valid.

            **Common mistakes to avoid**:
            - Guessing line numbers instead of reading the file.
            - Paraphrasing / reformatting code in ``fix_before``.
            - Setting ``start_line == end_line`` when the vulnerable
              code spans multiple lines.
            - Bundling an import addition and a far-away code change
              into one location — split them.
            - Padding ``fix_before`` with surrounding context lines
              that aren't part of the fix.
            - Duplicating the same change across multiple locations.
        fix_verification: REQUIRED whenever any ``code_locations`` entry
            carries a ``fix_after``. A reviewer can apply that
            suggestion with one click, so an unverified fix ships
            straight into the codebase. Before writing this field, work
            the gates **in order** and never trade an earlier one for a
            later one:

            1. **Security closure** — re-trace the source → sink path
               through the *patched* code and state why it is now
               blocked. Re-run the PoC against the fix if you can.
            2. **Bypass review** — re-read the diff *without* leaning on
               the rationale that produced it. Name the sibling call
               sites, equivalent sinks, and alternate malicious input
               classes you checked, and try at least one.
            3. **Preserved behavior** — name the legitimate inputs,
               public APIs, and error semantics that must keep working,
               and confirm the patch leaves them intact. A fix that
               breaks the feature is not a fix.
            4. **Repository checks** — run the narrowest relevant
               syntax / type / lint / test check that covers the
               changed lines.

            Then write what you did: the commands you ran and their
            results, and every gate you could only reason about rather
            than execute, marked explicitly as a gap. Do not claim a
            gate passed because it looks right. If a gate fails, revise
            the patch or drop ``fix_after`` and leave the location
            informational — never compensate for a failed security
            closure with a smaller diff or extra prose.

            Also use this field to record the narrowest-complete-change
            judgement: prefer the smallest repository-native fix that
            fully enforces the invariant, using existing helpers, with
            no unrelated refactors folded in.
        fix_pr_body: Optional. When source is available and you have a
            concrete fix, a markdown PR-description body proposing the
            fix (summary + rationale). Prose/markdown only — the code
            change itself belongs in ``code_locations``. Omit for
            black-box findings.
        grants: Optional. What this confirmed finding gives an attacker
            for the next step, as a list of ``{capability, role?,
            request_id?, artifacts?, note?}``. ``capability`` is one of
            ``identifiers_leaked``, ``credential``, ``session_of_role``,
            ``cross_user_write``, ``client_script``, ``file_read``,
            ``ssrf_internal``, ``code_execution``. ``session_of_role``
            needs ``role`` (e.g. ``admin``) and the ``request_id`` of a
            captured request made with that session. Every ``request_id``
            must also be in ``http_exchange_ids``. ``artifacts`` holds up
            to 10 leaked ids or emails, never secret values: point at the
            request that carries a secret instead. Omit when the finding
            gives nothing to build on.
        oast_tags: Optional. The ``oast.py`` tags whose callbacks prove this
            finding (blind SSRF, XXE, command injection). Checked against
            the sandbox's interaction log when you file. If none has fired
            yet, a coverage row stays open until an update proves one.
        authz_request_ids: Optional. Proxy request ids you ran through
            ``diff_replay`` whose verdict shows another identity, or no
            identity, getting the owner's data. Checked against its results;
            a verified one adds its proving replay to ``http_exchange_ids``
            and closes the coverage row ``diff_replay`` opened for it.
    """
    (
        http_exchange_ids,
        http_exchange_errors,
        http_exchange_warning,
    ) = await _verify_http_exchange_ids(ctx, http_exchange_ids)
    tags, authz_ids, evidence_ref_errors = normalize_machine_evidence_refs(
        oast_tags, authz_request_ids
    )
    if http_exchange_errors or evidence_ref_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": [*http_exchange_errors, *evidence_ref_errors],
            },
            ensure_ascii=False,
            default=str,
        )
    machine_evidence = await _checked_machine_evidence(ctx, tags, authz_ids)
    http_exchange_ids = (
        await _add_replay_exchanges(ctx, http_exchange_ids or [], machine_evidence)
        or http_exchange_ids
    )

    agent_id, agent_name = _caller_identity(ctx)

    result = await _do_create(
        title=title,
        description=description,
        impact=impact,
        target=target,
        technical_analysis=technical_analysis,
        poc_description=poc_description,
        poc_script_code=poc_script_code,
        remediation_steps=remediation_steps,
        # Required here: internal callers may omit it, the agent may not.
        remediation_summary=remediation_summary or "",
        evidence=evidence,
        assumptions=assumptions,
        counterevidence=counterevidence,
        confidence=confidence,
        confidence_rationale=confidence_rationale,
        severity_change_conditions=severity_change_conditions,
        fix_effort=fix_effort,
        cvss_breakdown=cvss_breakdown,
        cvss_rationale=cvss_rationale,
        endpoint=endpoint,
        method=method,
        cve=cve,
        cwe=cwe,
        code_locations=code_locations,
        http_exchange_ids=http_exchange_ids,
        fix_verification=fix_verification,
        fix_pr_body=fix_pr_body,
        cvss4_vector=cvss4_vector,
        grants=grants,
        # Only what checked out is kept; the agent hears about the rest.
        machine_evidence=merge_machine_evidence(None, machine_evidence),
        agent_id=agent_id,
        agent_name=agent_name,
    )
    result = _linked_to_coverage(ctx, result, machine_evidence, agent_id, agent_name)
    result = _with_evidence_note(result, machine_evidence)
    return json.dumps(_with_warning(result, http_exchange_warning), ensure_ascii=False, default=str)


@function_tool(timeout=60, strict_mode=False)
async def update_vulnerability_report(
    ctx: RunContextWrapper,
    report_id: str,
    update_reason: str,
    title: str | None = None,
    description: str | None = None,
    impact: str | None = None,
    target: str | None = None,
    technical_analysis: str | None = None,
    poc_description: str | None = None,
    poc_script_code: str | None = None,
    remediation_steps: str | None = None,
    remediation_summary: str | None = None,
    evidence: str | None = None,
    assumptions: str | None = None,
    counterevidence: str | None = None,
    confidence: str | None = None,
    confidence_rationale: str | None = None,
    severity_change_conditions: str | None = None,
    fix_effort: str | None = None,
    cvss_breakdown: dict[str, str] | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    contextual_cvss_reasoning: str | None = None,
    cvss4_vector: str | None = None,
    cvss_rationale: dict[str, str] | None = None,
    grants: list[dict[str, Any]] | None = None,
    oast_tags: list[str] | None = None,
    authz_request_ids: list[str] | None = None,
) -> str:
    """Revise a vulnerability report that is already filed, keeping its id.

    Use this when you learn something a filed finding does not yet carry:

    - You built the working exploit after filing the finding on static
      evidence, so the PoC and the confidence change.
    - You chained the finding with another one and the real impact is
      higher, so the impact narrative and the CVSS vector change.
    - Further testing narrowed or weakened the finding, so the severity
      must come down.
    - Counterevidence, remediation, or a code location was wrong or
      incomplete.

    This is not deduplication. You do not need a duplicate verdict to
    revise your own finding, and you must not file a second report for a
    finding you can revise. Call ``list_reports`` or ``get_report`` first
    to find the id and read what the report already says.

    Pass only the fields you want to replace. Every other field stays as
    it is. Reporting rules of ``create_vulnerability_report`` apply to
    every field you pass, including the markdown and tone rules.

    Notes on specific fields:

    - The vector of the scan's CVSS version (``cvss4_vector`` for 4.0,
      ``cvss_breakdown`` for 3.1) replaces the rating: the score and the
      severity are recalculated from it, and it needs a full
      ``cvss_rationale`` with it. Pass ``cvss_rationale`` alone to correct
      only the reasons for the vector already on file. On a
      dependency finding it replaces the potential rating (the finding stays
      informational) and needs ``contextual_cvss_reasoning`` with it. Pass
      the reasoning alone to correct only the explanation on file.
    - A dependency finding never carries ``endpoint``, ``method`` or a PoC.
      File a proven exploit of the package as its own report.
    - A field that only explains another field is dropped when the field
      it explains changes and you pass no replacement. Pass
      ``confidence_rationale`` with a new ``confidence``, and
      ``severity_change_conditions`` with a new vector.
    - ``code_locations`` replaces the whole list. A location carrying
      ``fix_after`` needs ``fix_verification``.

    The report keeps its id, its original author, and its filing time. The
    revision is recorded in the report as update history, so state the
    reason plainly.

    Args:
        report_id: Id of the report to revise (format ``vuln-NNNN``).
        update_reason: What you learned that the report does not yet
            carry, in one or two sentences.
        title: Replacement title.
        description: Replacement overview.
        impact: Replacement impact narrative.
        target: Replacement affected asset.
        technical_analysis: Replacement technical details.
        poc_description: Replacement PoC steps (no code).
        poc_script_code: Replacement exploit script or payload.
        remediation_steps: Replacement remediation prose (no code).
        remediation_summary: Replacement one-sentence recommendation for the
            overview table. Revise it when the fix changes.
        evidence: Replacement evidence.
        assumptions: Replacement exploitability prerequisites.
        counterevidence: Replacement case against the finding.
        confidence: ``high`` / ``medium`` / ``low``.
        confidence_rationale: The gap behind a confidence below ``high``.
        severity_change_conditions: What would move the severity now.
        fix_effort: ``trivial`` / ``low`` / ``medium`` / ``high``.
        cvss_breakdown: All 8 CVSS 3.1 metrics. Replaces the score and the
            severity too when the scan rates with 3.1.
        endpoint: Replacement endpoint.
        method: Replacement HTTP method.
        cve: Replacement CVE id.
        cwe: Replacement CWE id.
        code_locations: Replacement code locations.
        http_exchange_ids: Replacement proxy request ids. Pass an empty
            list to remove all linked exchanges.
        fix_verification: Verification statement for an applyable fix.
        fix_pr_body: Replacement fix PR body.
        contextual_cvss_reasoning: Dependency findings only. What you
            observed in this codebase that justifies the contextual
            ``cvss_breakdown``.
        cvss4_vector: Replacement CVSS 4.0 vector. Replaces the score and
            the severity too when the scan rates with 4.0. A revised rating
            drops the other version's vector unless you pass it again.
        cvss_rationale: One reason per base metric of the scan's CVSS
            version (same shape as on create). The other version's vector
            is stored beside the rating and never re-rates the finding.
        grants: Replacement grants (same shape as on create). Pass an
            empty list to remove them.
        oast_tags: Callback tags to check (same as on create). What
            checks out is added to the report's machine-checked evidence.
        authz_request_ids: ``diff_replay`` request ids to check again.
    """
    (
        http_exchange_ids,
        http_exchange_errors,
        http_exchange_warning,
    ) = await _verify_http_exchange_ids(ctx, http_exchange_ids)
    tags, authz_ids, evidence_ref_errors = normalize_machine_evidence_refs(
        oast_tags, authz_request_ids
    )
    if http_exchange_errors or evidence_ref_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": [*http_exchange_errors, *evidence_ref_errors],
            },
            ensure_ascii=False,
            default=str,
        )
    machine_evidence = await _checked_machine_evidence(ctx, tags, authz_ids)
    base_ids = (
        http_exchange_ids
        if http_exchange_ids is not None
        else await asyncio.to_thread(_stored_http_exchange_ids, (report_id or "").strip())
    )
    if http_exchange_ids != []:  # an explicit [] clears the ids and stays cleared
        http_exchange_ids = (
            await _add_replay_exchanges(ctx, base_ids, machine_evidence) or http_exchange_ids
        )

    fields = {
        "title": title,
        "description": description,
        "impact": impact,
        "target": target,
        "technical_analysis": technical_analysis,
        "poc_description": poc_description,
        "poc_script_code": poc_script_code,
        "remediation_steps": remediation_steps,
        "remediation_summary": remediation_summary,
        "evidence": evidence,
        "assumptions": assumptions,
        "counterevidence": counterevidence,
        "confidence": confidence,
        "confidence_rationale": confidence_rationale,
        "severity_change_conditions": severity_change_conditions,
        "fix_effort": fix_effort,
        "cvss_breakdown": cvss_breakdown,
        "endpoint": endpoint,
        "method": method,
        "cve": cve,
        "cwe": cwe,
        "code_locations": code_locations,
        "http_exchange_ids": http_exchange_ids,
        "fix_verification": fix_verification,
        "fix_pr_body": fix_pr_body,
        "contextual_cvss_reasoning": contextual_cvss_reasoning,
        "cvss4_vector": cvss4_vector,
        "cvss_rationale": cvss_rationale,
        "grants": grants,
        "machine_evidence": merge_machine_evidence(None, machine_evidence)
        if machine_evidence
        else None,
    }
    if http_exchange_warning and all(value is None for value in fields.values()):
        return json.dumps(
            {"success": False, "error": http_exchange_warning, "report_id": report_id},
            ensure_ascii=False,
            default=str,
        )

    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _do_update,
        report_id=report_id,
        update_reason=update_reason,
        fields=fields,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    result = _linked_to_coverage(ctx, result, machine_evidence, agent_id, agent_name)
    result = _with_evidence_note(result, machine_evidence)
    return json.dumps(_with_warning(result, http_exchange_warning), ensure_ascii=False, default=str)


@function_tool(timeout=60)
async def delete_vulnerability_report(
    ctx: RunContextWrapper,
    report_id: str,
    delete_reason: str,
) -> str:
    """Withdraw a vulnerability report that later testing disproved.

    Use this when a finding you filed turns out not to be a vulnerability
    at all: the exploit only worked because of a mistake in your own test
    setup (a mixed-up session, a self-inflicted state change, a misread
    response), the behaviour is documented and intended, or the control
    you believed was missing is in fact enforced. The report is removed
    from the scan; it does not stay behind as a zero-severity entry.

    Do NOT use this for a finding that is real but weaker than filed —
    revise it with ``update_vulnerability_report`` so the severity, the
    impact and the counterevidence come down together. Do NOT rewrite a
    report into a "retracted" or "false positive" note either: delete it.

    Only withdraw a report you have re-tested yourself, whoever filed it.
    Call ``get_report`` first to read what it claims, then state in
    ``delete_reason`` exactly what disproved it, so the scan history shows
    who withdrew the finding and why. A withdrawn report cannot be restored; if new
    evidence later proves the issue, file it again.

    Args:
        report_id: Id of the report to withdraw (format ``vuln-NNNN``).
        delete_reason: What disproved the finding, in one or two
            sentences.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _do_delete,
        report_id=report_id,
        delete_reason=delete_reason,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


# Unproven dependency CVEs are informational; the advisory score is reference only.
DEPENDENCY_SEVERITY = "info"

_VALID_REACHABILITY = frozenset({"reachable", "not_reachable", "not_applicable", "undetermined"})


def _validate_manifest_path(manifest_path: str | None) -> str | None:
    """Return an error message when manifest_path is missing or unsafe."""
    path = (manifest_path or "").strip()
    if not path:
        return (
            "manifest_path is required: pass the repo-relative path of the "
            "lockfile/manifest where the vulnerable version was observed "
            "(trivy's Target, e.g. 'package-lock.json' or "
            "'services/api/pom.xml'). It binds the finding to its exact file "
            "so remediation can target the right repository."
        )
    if path.startswith("/") or "\\" in path or path.split("/")[0].endswith(":"):
        return f"manifest_path must be a relative path within the repository, got {path!r}"
    segments = path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        return f"manifest_path must not contain empty, '.', or '..' segments, got {path!r}"
    return None


_MAX_CONTEXTUAL_REASONING_CHARS = 2000


def _validate_contextual_cvss(
    breakdown: dict[str, str] | None,
    reasoning: str | None,
) -> list[str]:
    errors: list[str] = []
    if not breakdown:
        # Optional: an unproven dependency CVE is informational either way.
        if (reasoning or "").strip():
            errors.append(
                "contextual_cvss_reasoning explains a contextual_cvss_breakdown: pass both, "
                "or neither"
            )
        return errors
    for name, valid in _CVSS_VALID.items():
        value = breakdown.get(name)
        if value not in valid:
            errors.append(
                f"Invalid contextual_cvss_breakdown {name}: {value}. Must be one of: {valid}"
            )
    if not (reasoning or "").strip():
        errors.append(
            "contextual_cvss_reasoning is required with contextual_cvss_breakdown: state "
            "what you observed that justifies the potential rating. A contextual score with "
            "no reasoning is not shown."
        )
    return errors


def _validate_advisory_cvss(advisory_cvss: float | None) -> str | None:
    if advisory_cvss is None:
        return (
            "advisory_cvss is required: read the published advisory base score "
            "(0.0-10.0) off the advisory (trivy CVSS / NVD / GHSA). It is shown as "
            "the published reference next to the informational finding - do not omit "
            "or guess it."
        )
    if not 0.0 <= advisory_cvss <= 10.0:
        return f"advisory_cvss must be between 0.0 and 10.0, got {advisory_cvss}"
    return None


def _resolve_dependency_rating(
    contextual_cvss_breakdown: dict[str, str] | None,
) -> tuple[float | None, str | None]:
    """The optional potential (contextual) score and vector of a dependency CVE.

    A dependency finding is informational: a matching version proves no
    vulnerability. Neither this rating nor the advisory score rates it; both
    stay as reference. A demonstrated exploit is filed as its own finding with
    ``create_vulnerability_report``, which carries the real rating.
    """
    if not contextual_cvss_breakdown:
        return None, None
    score, _, vector = _calculate_cvss(contextual_cvss_breakdown)
    return score, vector


def _build_dependency_metadata(
    *,
    package_name: str,
    installed_version: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    advisory_cvss: float | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_score: float | None = None,
    contextual_cvss_vector: str | None = None,
    contextual_cvss_reasoning: str | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "package_name": package_name.strip(),
        "installed_version": installed_version.strip(),
    }
    if advisory_cvss is not None:
        metadata["advisory_cvss"] = advisory_cvss
    if package_ecosystem and package_ecosystem.strip():
        metadata["package_ecosystem"] = package_ecosystem.strip()
    if manifest_path and manifest_path.strip():
        metadata["manifest_path"] = manifest_path.strip()
    if fixed_version and fixed_version.strip():
        metadata["fixed_version"] = fixed_version.strip()
    if introduced_by and introduced_by.strip():
        metadata["introduced_by"] = introduced_by.strip()
    if dependency_path and dependency_path.strip():
        metadata["dependency_path"] = dependency_path.strip()
    if reachability and reachability.strip():
        metadata["reachability"] = reachability.strip()
        if reachability_evidence and reachability_evidence.strip():
            metadata["reachability_evidence"] = reachability_evidence.strip()
    # Contextual CVSS is only meaningful as the full breakdown, its computed
    # score/vector, and the reasoning a reader can check — an incomplete set
    # is dropped.
    reasoning = str(contextual_cvss_reasoning or "").strip()
    if (
        contextual_cvss_breakdown
        and contextual_cvss_score is not None
        and contextual_cvss_vector
        and reasoning
    ):
        metadata["contextual_cvss_breakdown"] = contextual_cvss_breakdown
        metadata["contextual_cvss_score"] = contextual_cvss_score
        metadata["contextual_cvss_vector"] = contextual_cvss_vector
        metadata["contextual_cvss_reasoning"] = reasoning[:_MAX_CONTEXTUAL_REASONING_CHARS]
    return metadata


_REACHABILITY_EVIDENCE_LABELS = {
    "reachable": "the advisory's vulnerable code runs in this codebase",
    "not_reachable": (
        "the package is loaded, but this advisory's vulnerable code does not run here"
    ),
    "not_applicable": (
        "the advisory does not apply here: the vulnerable package is not loaded, "
        "or the installed copy is not affected"
    ),
    "undetermined": (
        "black-box: no source to trace; the package was observed from outside the application"
    ),
}


def _build_dependency_evidence(
    *,
    cve: str,
    package_name: str,
    installed_version: str,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
) -> str:
    evidence = (
        f"**Advisory evidence:** `{cve}` applies to `{package_name}` "
        f"at installed version `{installed_version}`."
    )
    if fixed_version and fixed_version.strip():
        evidence += f" The advisory is fixed in `{fixed_version.strip()}`."
    if introduced_by and introduced_by.strip():
        evidence += (
            f"\n\n**Transitive dependency:** introduced by the direct "
            f"dependency `{introduced_by.strip()}`."
        )
    if dependency_path and dependency_path.strip():
        evidence += f"\n\n**Dependency chain:** `{dependency_path.strip()}`"
    label = _REACHABILITY_EVIDENCE_LABELS.get((reachability or "").strip().lower())
    if label:
        evidence += f"\n\n**Usage analysis:** {label}."
        if reachability_evidence and reachability_evidence.strip():
            evidence += f" {reachability_evidence.strip()}"
    return evidence


async def _do_create_dependency(  # noqa: PLR0912, PLR0915
    *,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    cwe: str | None,
    advisory_cvss: float | None,
    technical_analysis: str | None,
    fix_effort: str,
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    remediation_summary: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    remediation_summary, summary_error = _clean_remediation_summary(remediation_summary)
    if summary_error:
        errors.append(summary_error)
    required = {
        "title": title,
        "description": description,
        "target": target,
        "package_name": package_name,
        "installed_version": installed_version,
        "package_ecosystem": package_ecosystem,
        "impact": impact,
        "remediation_steps": remediation_steps,
        "assumptions": assumptions,
    }
    for name, value in required.items():
        if not str(value or "").strip():
            errors.append(f"{name} cannot be empty")

    parsed_cve = _extract_cve(cve or "")
    cve_err = _validate_cve(parsed_cve)
    if cve_err:
        errors.append(cve_err)

    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)

    fix_effort = (fix_effort or "").strip().lower()
    if fix_effort not in _VALID_FIX_EFFORT:
        errors.append(
            f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
        )

    manifest_err = _validate_manifest_path(manifest_path)
    if manifest_err:
        errors.append(manifest_err)

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    elif code_locations:
        errors.append(
            "code_locations were dropped as unusable - every location needs a relative "
            "'file' and an integer 'start_line'"
        )
    errors.extend(_validate_fix_verification(parsed_locations, fix_verification))

    reachability = (reachability or "").strip().lower()
    if not reachability:
        errors.append(
            "reachability is required: 'reachable', 'not_reachable' or 'not_applicable', or "
            "'undetermined' in black-box testing where there is no source to trace. With "
            "source code there is no 'unknown': finish the usage analysis before filing."
        )
    elif reachability not in _VALID_REACHABILITY:
        errors.append(
            f"Invalid reachability: {reachability!r}. Must be one of: {sorted(_VALID_REACHABILITY)}"
        )
    elif reachability == "undetermined" and parsed_locations:
        errors.append(
            "reachability 'undetermined' is only for black-box findings without source code; "
            "with code_locations, finish the usage analysis and give its verdict."
        )
    elif not (reachability_evidence or "").strip():
        errors.append(
            "reachability_evidence is required: cite the concrete proof (the call site "
            "and its source-to-sink trace for 'reachable'; the complete search or the "
            "condition that keeps the vulnerable path from running for 'not_reachable'; "
            "the search scope for 'not_applicable'). Never claim a verdict without evidence."
        )

    errors.extend(_validate_contextual_cvss(contextual_cvss_breakdown, contextual_cvss_reasoning))

    advisory_err = _validate_advisory_cvss(advisory_cvss)
    if advisory_err:
        errors.append(advisory_err)

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    severity = DEPENDENCY_SEVERITY
    try:
        contextual_score, contextual_vector = _resolve_dependency_rating(contextual_cvss_breakdown)
    except ValueError as exc:
        return {"success": False, "error": "Validation failed", "errors": [str(exc)]}
    dependency_metadata = _build_dependency_metadata(
        package_name=package_name,
        installed_version=installed_version,
        package_ecosystem=package_ecosystem,
        fixed_version=fixed_version,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        manifest_path=manifest_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
        advisory_cvss=advisory_cvss,
        contextual_cvss_breakdown=contextual_cvss_breakdown,
        contextual_cvss_score=contextual_score,
        contextual_cvss_vector=contextual_vector,
        contextual_cvss_reasoning=contextual_cvss_reasoning,
    )
    evidence = _build_dependency_evidence(
        cve=parsed_cve,
        package_name=package_name.strip(),
        installed_version=installed_version.strip(),
        fixed_version=fixed_version,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
    )

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; dependency report not persisted")
            return {
                "success": True,
                "message": f"Dependency finding '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        candidate = {
            "title": title,
            "description": description,
            "target": target,
            "cve": parsed_cve,
            "dependency_metadata": dependency_metadata,
            "technical_analysis": technical_analysis,
        }
        dedupe, _ = await _check_duplicate_of_filed(report_state, candidate)
        if dedupe.get("is_duplicate"):
            duplicate_id = dedupe.get("duplicate_id", "")
            return {
                "success": False,
                "error": (
                    f"Potential duplicate (id={duplicate_id[:8]}...) — "
                    "do not re-report the same dependency finding"
                ),
                "duplicate_of": duplicate_id,
                "confidence": dedupe.get("confidence", 0.0),
                "reason": dedupe.get("reason", ""),
            }

        # The exploit may have been filed first; link the inventory record to it.
        proven = _dynamic_findings_for_cve(report_state, parsed_cve)
        if proven:
            dependency_metadata["demonstrated_by"] = proven

        report_id = report_state.add_vulnerability_report(
            title=title,
            description=description,
            severity=severity,
            impact=impact,
            target=target,
            technical_analysis=technical_analysis,
            remediation_steps=remediation_steps,
            remediation_summary=remediation_summary
            or _dependency_remediation_summary(
                package_name.strip(), installed_version.strip(), fixed_version
            ),
            evidence=evidence,
            assumptions=assumptions,
            fix_effort=fix_effort,
            cvss=None,
            cve=parsed_cve,
            cwe=cwe,
            code_locations=parsed_locations,
            fix_verification=fix_verification,
            finding_class="dependency_cve",
            dependency_metadata=dependency_metadata,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
    except Exception as e:
        logger.exception("create_dependency_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to create dependency report: {e!s}. "
                "The finding was not stored; file it again."
            ),
        }
    else:
        logger.info(
            "Dependency report created: id=%s cve=%s package=%s severity=%s",
            report_id,
            parsed_cve,
            package_name,
            severity,
        )
        created_dependency: dict[str, Any] = {
            "success": True,
            "message": f"Dependency finding '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cve": parsed_cve,
        }
        if proven:
            created_dependency["demonstrated_by"] = proven
        return created_dependency


@function_tool(timeout=180, strict_mode=False)
async def create_dependency_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    advisory_cvss: float,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str,
    manifest_path: str | None = None,
    fixed_version: str | None = None,
    cwe: str | None = None,
    technical_analysis: str | None = None,
    fix_effort: str = "low",
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    remediation_summary: str | None = None,
) -> str:
    """File a known-CVE dependency (SCA) finding — one report per CVE x package.

    Use this instead of ``create_vulnerability_report`` when the finding
    is a **known-CVE supply-chain issue**: a vulnerable third-party
    package/version identified from a lockfile, manifest, SBOM, or from
    outside (a served bundle, a version banner, a leaked manifest).

    **It is filed as informational.** A matching version proves exposure,
    not a vulnerability, so the finding gets severity ``info`` and no score of
    its own; ``advisory_cvss`` is shown as the published reference. File every
    matched CVE anyway: the record carries the package, the version and the
    upgrade path.

    **Proving it.** Attempt exploitation only when the vulnerable function is
    plausibly reachable from an in-scope entry point (a code trace, or the
    affected feature is visibly exposed), and only against in-scope hosts,
    never a third-party CDN that serves the library. Use a safe,
    non-destructive check: a version or behavior oracle, a reflection, a
    read-only file, an out-of-band callback. Never test denial-of-service,
    ReDoS or resource-exhaustion CVEs. Stop after about three requests or
    variants per CVE. If it works, file the proof with
    ``create_vulnerability_report`` (same ``cve``, with its CVSS vector and
    rationale): that finding carries the real rating and is linked to this
    record. If it does not, note the attempt in ``assumptions``.

    **When to file**:

    - A dependency is pinned to a version covered by a published CVE.
    - You have verified the CVE ID and the installed version falls in the
      affected range (use ``web_search`` if unsure).

    **When NOT to file**:

    - Dynamically-proven vulnerabilities → use
      ``create_vulnerability_report`` (``finding_class`` dynamic).
    - Outdated-but-not-vulnerable dependencies with no CVE.
    - Re-reporting the same CVE/package already filed.

    **Reachability**: do NOT silently downgrade or suppress a finding
    because the vulnerable code path is not reached — report it, and record
    the verdict of the usage analysis in the structured ``reachability`` +
    ``reachability_evidence`` fields (see the dependency-cve-scanning skill
    for the procedure). The verdict answers one question for this advisory
    in this codebase, "does the vulnerable code run here?", and the tool
    rejects a report without it or without evidence:

    - ``reachable`` — the advisory's vulnerable code executes here:
      application code, or a package it calls on the application's behalf,
      calls the affected function, mode or feature.
    - ``not_reachable`` — the package is loaded, but this advisory's
      vulnerable path does not execute here (no caller of the affected API
      after a complete search, a call behind a condition that is false here,
      a parent package that never references the affected API, a mode this
      code never uses, a triggering argument that is a constant here).
    - ``not_applicable`` — the advisory does not apply to this codebase:
      nothing the shipped code loads imports the package, it is build or
      test tooling the artifact never runs, the installed copy is a patched
      or unaffected build, or the flaw is specific to a platform this code
      does not run on.

    ``contextual_cvss_breakdown`` is optional and recorded as the potential
    rating for prioritization; neither it nor ``advisory_cvss`` changes the
    informational severity. In black-box testing, where there is no source
    to trace, use reachability ``undetermined`` and cite what you observed
    (the bundle URL, the version banner, the scanner output) as evidence.

    **Formatting**: use markdown in text fields (``**bold**``, ``inline
    code`` for package/version identifiers, fenced code blocks for
    manifest excerpts). No internal paths/tooling/agent references.

    Args:
        title: e.g. ``"CVE-2024-1234 in lodash 4.17.20 (prototype pollution)"``.
        description: What the CVE is and why the pinned version is affected.
        target: Affected repository / project / manifest.
        cve: ``CVE-YYYY-NNNNN`` — required and must be verified.
        package_name: Affected package name (e.g. ``lodash``).
        installed_version: The version currently pinned/installed.
        impact: What the CVE enables; business risk in this context.
        remediation_steps: How to fix (usually upgrade to a fixed version).
        remediation_summary: One sentence for the report's overview table.
            Defaults to "Upgrade <package> from <installed> to <fixed> or
            later."; pass it when the fix is something else.
        assumptions: Exploitability/reachability assumptions & confidence.
        package_ecosystem: e.g. ``npm`` / ``pypi`` / ``maven`` / ``go``.
        fixed_version: First non-vulnerable version, if known.
        cwe: ``CWE-NNN`` (most specific) if certain, else omit.
        advisory_cvss: **Required.** Published advisory base score
            (0.0-10.0) — read it off the advisory (trivy CVSS / NVD / GHSA).
            It is shown as the published reference (the finding itself is
            informational), so it must be the real published value; do not
            guess or omit it.
        technical_analysis: Optional deeper mechanism/root-cause detail.
        fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``
            (dependency upgrades are usually ``trivial``/``low``).
        introduced_by: For a **transitive** dependency, the direct
            dependency (from the project's own manifest) that pulls the
            vulnerable package in, as ``name@version`` (e.g.
            ``express@4.18.1``). Omit when the vulnerable package is
            itself a direct dependency.
        dependency_path: The resolution chain from the direct dependency
            to the vulnerable package, joined with `` > `` (e.g.
            ``express@4.18.1 > body-parser@1.20.0 > qs@6.10.2``). Omit
            for direct dependencies.
        manifest_path: **Required.** The repo-relative path of the
            lockfile/manifest where the vulnerable version was observed —
            trivy's ``Target`` (e.g. ``package-lock.json``,
            ``services/api/pom.xml``). Strip any scan-workspace or repo
            checkout directory prefix so the path is relative to the
            repository root. This binds the finding to its exact file so
            remediation can target the right repository.
        reachability: **Required.** The verdict of the usage analysis for
            this CVE — ``reachable`` / ``not_reachable`` / ``not_applicable``,
            or ``undetermined`` in black-box testing without source code (not
            allowed together with ``code_locations``). Claim only what the
            evidence proves; with source code there is no ``unknown``,
            finish the analysis before filing.
        reachability_evidence: **Required.** The concrete proof for the
            verdict: repo-relative ``file:line`` of the import and of the
            call that reaches the affected symbol, the search scope and
            negative result behind ``not_applicable``, or the condition that
            keeps the vulnerable path from running behind ``not_reachable``.
            Whenever the affected symbol is called, also give the
            **source-to-sink trace** here: start at the vulnerable package
            call site and walk backwards hop by hop to the entry point
            that carries the input (HTTP route, CLI argument, queue
            message, webhook, config file), going one step deeper whenever
            a hop is a wrapper. Write it as ``entry point -> intermediate
            call -> package call`` with a ``file:line`` per hop, name what
            each hop enforces (auth, role check, validation, a flag that
            is off in production), and say who controls the input.
        code_locations: Where application code imports or calls the package —
            the evidence behind your ``reachability`` claim. List of dicts,
            same shape as ``create_vulnerability_report``::

                {"file": "src/api/client.ts", "start_line": 14, "end_line": 14,
                 "snippet": "const x = require('pkg')", "label": "imports it"}

            Cite the repo-relative ``file`` and the exact 1-based
            ``start_line`` where ``snippet`` actually sits — verify against
            the real file, never guess. A location may also propose
            the fix itself: ``fix_before`` (verbatim current code, e.g. the
            manifest pin line) + ``fix_after`` (same lines with the fixed
            version) — that combination requires ``fix_verification``.
        fix_verification: Required whenever any ``code_locations`` entry
            carries ``fix_after``. Same bar as a normal finding: security
            closure, bypass review, preserved behavior, and how each was
            checked.
        contextual_cvss_breakdown: Optional potential rating: full CVSS v3.1
            rating of this CVE **in this codebase** — the same 8-metric object as
            ``create_vulnerability_report``'s ``cvss_breakdown``:
            ``attack_vector`` (N/A/L/P), ``attack_complexity`` (L/H),
            ``privileges_required`` (N/L/H), ``user_interaction`` (N/R),
            ``scope`` (U/C), ``confidentiality`` / ``integrity`` /
            ``availability`` (N/L/H). All 8 metrics are required when the
            field is set, and the contextual score/vector are computed
            from them — you never supply a score. Start from the
            advisory's published metrics and change only what the
            **source-to-sink trace** you recorded in
            ``reachability_evidence`` proves is different here: derive
            ``attack_vector`` / ``privileges_required`` /
            ``user_interaction`` from what the entry point actually
            requires, ``attack_complexity`` from the preconditions the
            hops enforce, and the impact metrics from the data and
            privileges reachable at the sink. It is shown as the potential
            rating for prioritization and never sets the finding's severity.
            Send it when a source-to-sink trace gives you something to rate;
            skip it in black-box testing.
        contextual_cvss_reasoning: Required with ``contextual_cvss_breakdown``. Two to four detailed
            sentences that a reviewer can verify without opening the repo:
            how the application uses the package, which call sites or
            configuration you inspected (repo-relative ``file:line``),
            which input reaches the vulnerable code and whether an
            attacker controls it, and what the adjustment therefore
            changes. State the source-to-sink chain explicitly, hop by
            hop, as ``entry point -> intermediate call -> package call``
            with a ``file:line`` for each hop. Cite concrete evidence,
            never a generic statement such as "low risk". The user reads
            this text next to the adjusted score, so an adjustment
            without it is discarded.
    """
    agent_id, agent_name = _caller_identity(ctx)

    result = await _do_create_dependency(
        title=title,
        description=description,
        target=target,
        cve=cve,
        package_name=package_name,
        installed_version=installed_version,
        impact=impact,
        remediation_steps=remediation_steps,
        remediation_summary=remediation_summary,
        assumptions=assumptions,
        package_ecosystem=package_ecosystem,
        fixed_version=fixed_version,
        cwe=cwe,
        advisory_cvss=advisory_cvss,
        technical_analysis=technical_analysis,
        fix_effort=fix_effort,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        manifest_path=manifest_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
        code_locations=code_locations,
        fix_verification=fix_verification,
        contextual_cvss_breakdown=contextual_cvss_breakdown,
        contextual_cvss_reasoning=contextual_cvss_reasoning,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "none": 5,
}
_VALID_SEVERITIES = frozenset(_SEVERITY_ORDER)
_VALID_FINDING_CLASSES = frozenset({"dynamic", "dependency_cve"})
_REPORT_DESCRIPTION_PREVIEW_CHARS = 280

# Compact, listing-safe fields — no full bodies / PoC code / evidence.
_REPORT_SUMMARY_FIELDS = (
    "id",
    "title",
    "severity",
    "cvss",
    "confidence",
    "finding_class",
    "cve",
    "cwe",
    "target",
    "endpoint",
    "method",
    "fix_effort",
    "grants",
    "agent_name",
    "timestamp",
)


def _report_severity_rank(report: dict[str, Any]) -> int:
    return _SEVERITY_ORDER.get(str(report.get("severity", "")).lower(), 99)


def _report_matches_filters(
    report: dict[str, Any],
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
) -> bool:
    if severity and str(report.get("severity", "")).lower() != severity:
        return False
    if finding_class and str(report.get("finding_class", "dynamic")).lower() != finding_class:
        return False
    if target:
        target_lower = target.lower()
        haystack = f"{report.get('target', '')} {report.get('endpoint', '')}".lower()
        if target_lower not in haystack:
            return False
    if search:
        search_lower = search.lower()
        title_match = search_lower in str(report.get("title", "")).lower()
        desc_match = search_lower in str(report.get("description", "")).lower()
        if not (title_match or desc_match):
            return False
    return True


def _mark_authorship(
    entry: dict[str, Any], report: dict[str, Any], caller_agent_id: str | None
) -> dict[str, Any]:
    """Flag whether ``report`` was filed by the agent making this call."""
    if caller_agent_id is not None and report.get("agent_id") == caller_agent_id:
        entry["by_you"] = True
    return entry


def _to_report_summary_entry(
    report: dict[str, Any], caller_agent_id: str | None = None
) -> dict[str, Any]:
    entry = {
        field: report[field] for field in _REPORT_SUMMARY_FIELDS if report.get(field) is not None
    }
    description = str(report.get("description", "")).strip()
    if description:
        if len(description) > _REPORT_DESCRIPTION_PREVIEW_CHARS:
            entry["description_preview"] = (
                f"{description[:_REPORT_DESCRIPTION_PREVIEW_CHARS].rstrip()}..."
            )
        else:
            entry["description_preview"] = description
    return _mark_authorship(entry, report, caller_agent_id)


def _severity_counts(reports: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for report in reports:
        sev = str(report.get("severity", "")).lower() or "none"
        counts[sev] = counts.get(sev, 0) + 1
    return {sev: counts[sev] for sev in _SEVERITY_ORDER if sev in counts}


async def _run_report_reader(fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except (ImportError, AttributeError) as e:
        logger.exception("report reader failed")
        return {"success": False, "error": f"Failed to read reports: {e!s}"}


def _do_list_reports(
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
    include_details: bool,
    caller_agent_id: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    severity = (clean_optional(severity) or "").lower() or None
    if severity and severity not in _VALID_SEVERITIES:
        errors.append(
            f"Invalid severity: {severity!r}. Must be one of: {sorted(_VALID_SEVERITIES)}"
        )
    finding_class = (clean_optional(finding_class) or "").lower() or None
    if finding_class and finding_class not in _VALID_FINDING_CLASSES:
        errors.append(
            f"Invalid finding_class: {finding_class!r}. "
            f"Must be one of: {sorted(_VALID_FINDING_CLASSES)}"
        )
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": True,
            "reports": [],
            "filtered_count": 0,
            "total_count": 0,
            "severity_counts": {},
            "warning": "Report state unavailable - no reports have been filed yet",
        }

    all_reports = report_state.get_existing_vulnerabilities()
    matched = [
        r
        for r in all_reports
        if _report_matches_filters(
            r,
            severity=severity,
            finding_class=finding_class,
            target=clean_optional(target),
            search=clean_optional(search),
        )
    ]
    matched.sort(key=lambda r: (_report_severity_rank(r), str(r.get("id", ""))))

    reports = [
        _mark_authorship(dict(r), r, caller_agent_id)
        if include_details
        else _to_report_summary_entry(r, caller_agent_id)
        for r in matched
    ]
    return {
        "success": True,
        "reports": reports,
        "filtered_count": len(reports),
        "total_count": len(all_reports),
        "severity_counts": _severity_counts(all_reports),
    }


def _do_get_report(report_id: str, caller_agent_id: str | None = None) -> dict[str, Any]:
    report_id = (report_id or "").strip()
    if not report_id:
        return {"success": False, "error": "report_id cannot be empty", "report": None}

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
            "report": None,
        }

    for report in report_state.get_existing_vulnerabilities():
        if report.get("id") == report_id:
            return {
                "success": True,
                "report": _mark_authorship(dict(report), report, caller_agent_id),
            }
    return {
        "success": False,
        "error": f"Report with id '{report_id}' not found",
        "report": None,
    }


@function_tool(timeout=30)
async def list_reports(
    ctx: RunContextWrapper,
    severity: str | None = None,
    finding_class: str | None = None,
    target: str | None = None,
    search: str | None = None,
    include_details: bool = False,
) -> str:
    """List vulnerability reports filed so far in this scan — metadata-first.

    **For the orchestrator / root agent.** This is an orchestration tool
    for tracking scan-wide coverage and assembling the final report — leaf
    / specialist agents do their own testing and file findings; they should
    NOT call this. If you are a subagent, ignore it and focus on your task.

    Reports are shared across **every** agent in the scan, so this returns
    findings filed by any agent (root or child), not just your own. As the
    root agent, use it to track progress, avoid dispatching work on
    already-covered ground, reason about attack-chaining across confirmed
    findings, and build the ``finish_scan`` executive summary.

    By default each entry is compact: ``id``, ``title``, ``severity``,
    ``cvss``, ``confidence``, ``finding_class``, ``cve`` / ``cwe``,
    ``target`` / ``endpoint``, ``fix_effort``, ``agent_name`` (who filed it), ``timestamp``,
    plus a 280-char ``description_preview``. Entries you filed yourself are
    flagged ``by_you: true``. The response also carries
    ``total_count`` and ``severity_counts`` (counts per severity across all
    reports, ignoring filters). Set ``include_details=True`` for full report
    bodies (PoC, evidence, remediation, code_locations) — token-expensive;
    prefer ``get_report`` to drill into a single finding.

    Filters compose (all must match): ``severity`` and ``finding_class``
    match exactly, ``target`` is a substring match against target/endpoint,
    and ``search`` is a substring match against title/description. Results
    are ordered by severity (critical -> info), then report id.

    This is read-only — it never files or dedupes anything.

    Args:
        severity: Filter to one of ``critical`` / ``high`` / ``medium`` /
            ``low`` / ``info`` / ``none``.
        finding_class: Filter to ``dynamic`` (PoC-backed) or
            ``dependency_cve`` (known-CVE supply-chain).
        target: Substring match against a report's target / endpoint.
        search: Substring match against title and description.
        include_details: When False (default) entries are compact; when
            True full report bodies are returned.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await _run_report_reader(
            _do_list_reports,
            severity=severity,
            finding_class=finding_class,
            target=target,
            search=search,
            include_details=include_details,
            caller_agent_id=caller_agent_id,
        ),
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def get_report(ctx: RunContextWrapper, report_id: str) -> str:
    """Fetch one vulnerability report by its id (e.g. ``vuln-0001``).

    Returns the full report body — description, impact, technical analysis,
    PoC, evidence, remediation, CVSS breakdown, and any ``code_locations``.
    Use ``list_reports`` first to find ids; this is the cheap way to read a
    single finding in full without pulling every body.

    Read-only.

    Args:
        report_id: Report id from ``list_reports`` or a
            ``create_vulnerability_report`` / ``create_dependency_report``
            response (format ``vuln-NNNN``).
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await _run_report_reader(_do_get_report, report_id, caller_agent_id),
        ensure_ascii=False,
        default=str,
    )
