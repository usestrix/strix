"""Machine-checked evidence for a vulnerability report.

An agent may cite an out-of-band callback tag (``oast_tags``) or a request it
ran through ``diff_replay`` (``authz_request_ids``). The report tool checks each
reference when the report is filed and stores the outcome beside the agent's own
evidence. A reference that does not check out never blocks the report: it is
stored with ``verified: False`` and the agent is told, so it can look again or
reconsider its confidence. Only verified items reach the client report.

The check result is a snapshot. The sandbox's interaction log may be gone after
a resume, so nothing here is recomputed when the report is rendered.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

from strix.core.oast import OAST_DIR_SANDBOX_PATH
from strix.core.retest import as_list, as_mapping
from strix.tools.diff_replay.tools import get_authz_matrix


logger = logging.getLogger(__name__)

MAX_REFS_PER_KIND = 10
OAST_CHECK_TIMEOUT_SECONDS = 8
# The verdicts diff_replay gives when another identity, or no identity, got the
# owner's data. Every other verdict is stored as it is, unverified.
VULNERABLE_AUTHZ_VERDICTS = frozenset({"other_identity_gets_owner_data", "same_data_without_login"})

_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_REQUEST_ID_RE = re.compile(r"^[0-9]{1,20}$")
# Interaction fields come from whoever reached the callback host. Only values of
# these shapes are kept, so no target-controlled text reaches a report or prompt.
_REMOTE_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")
_TIMESTAMP_RE = re.compile(r"^[0-9T:.+\-Z ]{8,40}$")
_PROTOCOLS = frozenset({"dns", "http", "https", "smtp", "smtps", "ldap", "ftp", "smb"})

# Runs in the sandbox. Counts exact tag hits in the interaction log and prints
# only structured fields; the raw request never leaves the sandbox.
_OAST_CHECK_SCRIPT = """
import json, re, sys
path, tags = sys.argv[1], sys.argv[2:]
# Same rule as oast.py poll: the full id, or the tag starting a hostname label
# inside the raw request. The raw request is read here and never printed.
label = {t: re.compile(r"(?<![a-z0-9-])" + re.escape(t) + "[.]") for t in tags}
found = {t: {"hits": 0, "protocols": [], "first_seen": "", "remote": ""} for t in tags}
try:
    handle = open(path, encoding="utf-8")
except OSError:
    print(json.dumps({"log": False, "tags": found}))
    sys.exit(0)
with handle:
    for line in handle:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        full_id = str(entry.get("full-id") or "").lower()
        raw = str(entry.get("raw-request") or "").lower()
        for tag in tags:
            if full_id != tag and not full_id.startswith(tag + ".") and not label[tag].search(raw):
                continue
            item = found[tag]
            item["hits"] += 1
            protocol = str(entry.get("protocol") or "").lower()
            if protocol and protocol not in item["protocols"]:
                item["protocols"].append(protocol)
            if not item["first_seen"]:
                item["first_seen"] = str(entry.get("timestamp") or "")
                item["remote"] = str(entry.get("remote-address") or "")
print(json.dumps({"log": True, "tags": found}))
"""


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _normalize_refs(raw: Any, name: str, pattern: re.Pattern[str]) -> tuple[list[str], list[str]]:
    if raw is None:
        return [], []
    values = as_list(raw)
    if not values and raw != []:
        return [], [f"{name} must be a list"]
    refs: list[str] = []
    errors: list[str] = []
    for index, value in enumerate(values):
        ref = str(value).strip().lower() if isinstance(value, (str, int)) else ""
        if not pattern.match(ref):
            errors.append(f"{name}[{index}] is not a valid value: {str(value)[:60]!r}")
        elif ref not in refs:
            refs.append(ref)
    if len(refs) > MAX_REFS_PER_KIND:
        errors.append(f"{name} can contain at most {MAX_REFS_PER_KIND} entries")
    return refs, errors


def normalize_machine_evidence_refs(
    oast_tags: Any, authz_request_ids: Any
) -> tuple[list[str], list[str], list[str]]:
    """Validate the cited references; returns ``(tags, request_ids, errors)``."""
    tags, tag_errors = _normalize_refs(oast_tags, "oast_tags", _TAG_RE)
    ids, id_errors = _normalize_refs(authz_request_ids, "authz_request_ids", _REQUEST_ID_RE)
    return tags, ids, tag_errors + id_errors


def _oast_detail(raw: Any) -> dict[str, Any]:
    item = as_mapping(raw) or {}
    hits = item.get("hits")
    detail: dict[str, Any] = {"hits": hits if isinstance(hits, int) and hits >= 0 else 0}
    protocols = [str(p) for p in as_list(item.get("protocols")) if p in _PROTOCOLS]
    if protocols:
        detail["protocols"] = protocols[:5]
    first_seen = str(item.get("first_seen") or "")
    if _TIMESTAMP_RE.match(first_seen):
        detail["first_seen"] = first_seen
    remote = str(item.get("remote") or "")
    if _REMOTE_RE.match(remote):
        detail["remote"] = remote
    return detail


async def _check_oast(session: Any, tags: list[str]) -> list[dict[str, Any]]:
    checked_at = _now()

    def unavailable() -> list[dict[str, Any]]:
        return [
            {
                "kind": "oast",
                "ref": tag,
                "verified": False,
                "status": "check_unavailable",
                "checked_at": checked_at,
            }
            for tag in tags
        ]

    if session is None:
        return unavailable()
    try:
        result = await session.exec(
            "python3",
            "-c",
            _OAST_CHECK_SCRIPT,
            f"{OAST_DIR_SANDBOX_PATH}/interactions.jsonl",
            *tags,
            shell=False,
            timeout=OAST_CHECK_TIMEOUT_SECONDS,
        )
        if not result.ok():
            return unavailable()
        payload = json.loads(result.stdout.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 - a failed check must never block the report
        logger.warning("OAST evidence check failed", exc_info=True)
        return unavailable()
    found = as_mapping((as_mapping(payload) or {}).get("tags"))
    if found is None:
        return unavailable()
    items: list[dict[str, Any]] = []
    for tag in tags:
        detail = _oast_detail(found.get(tag))
        verified = detail["hits"] > 0
        items.append(
            {
                "kind": "oast",
                "ref": tag,
                "verified": verified,
                "status": "verified" if verified else "no_hits",
                "checked_at": checked_at,
                "detail": detail,
            }
        )
    return items


def _check_authz(request_ids: list[str]) -> list[dict[str, Any]]:
    checked_at = _now()
    matrix = {str(e.get("request_id")): e for e in get_authz_matrix()}
    items: list[dict[str, Any]] = []
    for request_id in request_ids:
        entry = matrix.get(request_id)
        if entry is None:
            items.append(
                {
                    "kind": "authz",
                    "ref": request_id,
                    "verified": False,
                    "status": "unknown_ref",
                    "checked_at": checked_at,
                }
            )
            continue
        verdict = str(entry.get("verdict") or "")
        verified = verdict in VULNERABLE_AUTHZ_VERDICTS
        items.append(
            {
                "kind": "authz",
                "ref": request_id,
                "verified": verified,
                "status": "verified" if verified else "other_verdict",
                "checked_at": checked_at,
                "detail": {"verdict": verdict, "tested_at": str(entry.get("tested_at") or "")},
            }
        )
    return items


async def check_machine_evidence(
    session: Any, oast_tags: list[str], authz_request_ids: list[str]
) -> list[dict[str, Any]]:
    """Check each cited reference now and return the snapshot to store."""
    items: list[dict[str, Any]] = []
    if oast_tags:
        items.extend(await _check_oast(session, oast_tags))
    if authz_request_ids:
        items.extend(_check_authz(authz_request_ids))
    return items


_UNVERIFIED_REASONS = {
    "no_hits": "no callback with this tag has arrived yet",
    "check_unavailable": "the sandbox could not be checked just now",
    "unknown_ref": "diff_replay has no result for this request id",
    "other_verdict": "diff_replay did not find another identity getting the owner's data",
}


def unverified_note(items: list[dict[str, Any]]) -> str | None:
    """What the agent should know about the references that did not check out."""
    lines = [
        f"{item['kind']} {item['ref']}: {_UNVERIFIED_REASONS.get(item['status'], item['status'])}"
        for item in items
        if not item.get("verified")
    ]
    if not lines:
        return None
    return (
        "The report is stored. These references did not check out and are not kept "
        "with it: "
        + "; ".join(lines)
        + ". Check again (poll the tag, rerun diff_replay) and update the report, or "
        "reconsider its confidence."
    )
