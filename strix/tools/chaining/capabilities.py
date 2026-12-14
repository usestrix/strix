"""What a confirmed finding gives the attacker, as a small validated vocabulary.

A confirmed finding is often the input for the next step of an attack, not its
end. ``grants`` on a report records which of these capabilities it provides, so
the root agent can build on it (for example by replaying a captured session as
a ``diff_replay`` identity) and attack chains can show what they add up to.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from strix.core.retest import as_list, as_mapping


CAPABILITIES: dict[str, str] = {
    "identifiers_leaked": "other users' ids, emails or usernames",
    "credential": "a usable secret: reset token, API key, JWT, password, signing key",
    "session_of_role": "a working session as another user or role (takeover, escalation)",
    "cross_user_write": "can modify other users' objects",
    "client_script": "script runs in another user's browser",
    "file_read": "arbitrary file or source read",
    "ssrf_internal": "requests reach the internal network",
    "code_execution": "code runs on the server",
}

MAX_GRANTS = 5
MAX_ARTIFACTS = 10
_MAX_ARTIFACT_CHARS = 120
_MAX_NOTE_CHARS = 200
_ROLE_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_REQUEST_ID_RE = re.compile(r"^[0-9]{1,20}$")
_SECRET_MIN_CHARS = 24
_SECRET_MIN_ENTROPY = 3.5
# Common record ids are long and random-looking too, but they are identifiers.
_ID_FORMS_RE = re.compile(
    r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})$",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[^@\s:/]+@[^@\s:/]+\.[a-z]{2,}$", re.IGNORECASE)
# Hex or base64-style runs this long are tokens and hashes even at low entropy.
_TOKEN_RUN_RE = re.compile(r"^[A-Za-z0-9+/_=.-]{32,}$")


def _looks_like_secret(value: str) -> bool:
    """Heuristic backstop: long, random-looking strings are tokens, never store them raw.

    It cannot catch every secret (a short or dictionary password passes), so the
    prompt still tells agents to reference the carrying request instead.
    """
    if len(value) < _SECRET_MIN_CHARS or _EMAIL_RE.match(value) or _ID_FORMS_RE.match(value):
        return False
    if ":" in value and "@" in value:
        return True  # user:password@host
    if _TOKEN_RUN_RE.match(value) and any(c.isdigit() for c in value):
        return True
    counts = Counter(value)
    entropy = -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())
    return entropy >= _SECRET_MIN_ENTROPY


def _artifacts(where: str, raw: object) -> tuple[list[str], list[str]]:
    """Leaked ids or emails, never secret values."""
    if raw in (None, "", []):
        return [], []
    if not isinstance(raw, list):
        return [], [f"{where}.artifacts must be a list of ids or emails"]
    items: list[object] = list(raw)  # pyright: ignore[reportUnknownArgumentType]
    if any(not isinstance(a, str | int) or isinstance(a, bool) for a in items):
        return [], [f"{where}.artifacts must be a list of ids or emails (strings)"]
    artifacts = [str(a).strip() for a in items if str(a).strip()]
    errors: list[str] = []
    if len(artifacts) > MAX_ARTIFACTS:
        errors.append(f"{where}.artifacts can hold at most {MAX_ARTIFACTS} values")
    for artifact in artifacts:
        if len(artifact) > _MAX_ARTIFACT_CHARS:
            errors.append(f"{where}.artifacts values must be at most {_MAX_ARTIFACT_CHARS} chars")
        elif _looks_like_secret(artifact):
            errors.append(
                f"{where}.artifacts must not contain secret values; reference the request "
                "that carries the secret with request_id instead"
            )
    return artifacts, errors


def _one(index: int, raw: object) -> tuple[dict[str, Any] | None, list[str]]:
    where = f"grants[{index}]"
    item = as_mapping(raw)
    if item is None:
        return None, [f"{where} must be an object with a 'capability'"]
    errors: list[str] = []
    capability = str(item.get("capability") or "").strip().lower()
    if capability not in CAPABILITIES:
        return None, [f"{where}.capability must be one of: {', '.join(CAPABILITIES)}"]
    grant: dict[str, Any] = {"capability": capability}

    role = item.get("role")
    if capability == "session_of_role":
        role = str(role or "user").strip().lower()
        if not _ROLE_RE.match(role):
            errors.append(f"{where}.role must be a short slug like 'admin' or 'user'")
        grant["role"] = role
    elif role not in (None, ""):
        errors.append(f"{where}.role only applies to session_of_role")

    request_id = str(item.get("request_id") or "").strip()
    if request_id:
        if not _REQUEST_ID_RE.match(request_id):
            errors.append(f"{where}.request_id must be a numeric proxy request id")
        grant["request_id"] = request_id
    elif capability == "session_of_role":
        errors.append(
            f"{where}.request_id is required for session_of_role: the id of a captured "
            "request made with that session, so it can be replayed as that identity"
        )

    artifacts, artifact_errors = _artifacts(where, item.get("artifacts"))
    errors.extend(artifact_errors)
    if artifacts:
        grant["artifacts"] = artifacts

    note = " ".join(str(item.get("note") or "").split())
    if any(_looks_like_secret(word) for word in note.split()):
        errors.append(f"{where}.note must not contain secret values")
    elif note:
        grant["note"] = note[:_MAX_NOTE_CHARS]
    return (None if errors else grant), errors


def normalize_grants(raw: Any) -> tuple[list[dict[str, Any]] | None, list[str]]:
    """Validate ``grants``. Returns (None, []) when absent; duplicates collapse."""
    if raw is None:
        return None, []
    if not isinstance(raw, list):
        return None, [
            "grants must be a list of {capability, role?, request_id?, artifacts?, note?}"
        ]
    items: list[object] = list(raw)  # pyright: ignore[reportUnknownArgumentType]
    errors: list[str] = []
    grants: dict[tuple[str, str], dict[str, Any]] = {}
    for index, entry in enumerate(items):
        grant, grant_errors = _one(index, entry)
        errors.extend(grant_errors)
        if grant is not None:
            key = (grant["capability"], grant.get("role", ""))
            grants[key] = _combine(grants.get(key), grant)
    if len(grants) > MAX_GRANTS:
        errors.append(f"grants can hold at most {MAX_GRANTS} capabilities")
    if errors:
        return None, errors
    return list(grants.values()), []


def _key(grant: object) -> tuple[str, str] | None:
    """The identity of a grant, or None for loaded data that is not a grant."""
    item = as_mapping(grant)
    if item is None:
        return None
    capability = item.get("capability")
    role = item.get("role") or ""
    if not isinstance(capability, str) or capability not in CAPABILITIES:
        return None
    return capability, role if isinstance(role, str) else ""


def _combine(old: dict[str, Any] | None, new: dict[str, Any]) -> dict[str, Any]:
    """Same capability twice: keep every artifact, prefer the newer request id and note."""
    if old is None:
        return new
    artifacts = list(
        dict.fromkeys(
            str(a) for a in [*as_list(old.get("artifacts")), *as_list(new.get("artifacts"))]
        )
    )
    combined = {**old, **new}
    if artifacts:
        combined["artifacts"] = artifacts[:MAX_ARTIFACTS]
    return combined


def merge_grants(old: object, new: object) -> list[dict[str, Any]]:
    """Union of two grant lists, capped at MAX_GRANTS (newest kept). Skips corrupt entries."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for source in (old, new):
        for raw in as_list(source):
            key = _key(raw)
            grant = as_mapping(raw)
            if key is None or grant is None:
                continue
            merged[key] = _combine(merged.pop(key, None), grant)
    return list(merged.values())[-MAX_GRANTS:]


def unreferenced_request_ids(grants: list[dict[str, Any]], exchange_ids: list[str]) -> list[str]:
    """Grant request ids that are not among the finding's verified exchange ids."""
    known = set(exchange_ids)
    return [g["request_id"] for g in grants if g.get("request_id") and g["request_id"] not in known]


def describe(grants: object) -> str:
    """Human line for reports, without internal request ids. Tolerates loaded data."""
    parts: list[str] = []
    for grant in grants if isinstance(grants, list) else []:  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(grant, dict):
            continue
        capability = grant.get("capability")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        if not isinstance(capability, str) or not capability:
            continue
        role = grant.get("role")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        parts.append(f"{capability} ({role})" if isinstance(role, str) and role else capability)
    return ", ".join(parts)
