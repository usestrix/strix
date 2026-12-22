"""Compare HTTP responses for authorization testing: pure functions, no I/O.

The question ``diff_replay`` asks is "does identity B get identity A's data
from A's request?". Status codes alone answer it badly: apps return 200 with
an error body, 200 with the caller's *own* data, or 404 for "not yours". So
the comparison works on content:

- ``volatile_paths``: JSON fields that differ between two replays of the same
  request by its owner (timestamps, CSRF tokens, request ids). They are
  ignored everywhere else.
- ``canaries``: the owner response's remaining scalar values that are
  distinctive enough to recognise (no booleans, no small numbers, no short
  words). Finding most of them in B's response means B got A's data.
- ``classify_access``: one probe response against the owner baseline.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal, cast


Access = Literal[
    "denied", "same_data", "partial_overlap", "different_data", "error", "inconclusive"
]

# Header, query and body names that carry an identity. Broad on purpose: a credential
# left in place makes the "other identity" replay still act as the owner.
CREDENTIAL_HEADER_RE = re.compile(
    r"auth|cookie|token|api[-_]?key|secret|session|jwt|bearer|csrf|xsrf", re.I
)

# Share of the owner's distinctive values that must reappear to call it "the same data".
# Non-JSON pages share navigation and boilerplate words, so they need more.
SAME_DATA_OVERLAP = 0.6
SAME_PAGE_OVERLAP = 0.9
PARTIAL_OVERLAP = 0.2
# Below this size an owner body says too little to compare (``{}``, ``[]``, ``"ok"``).
_MIN_COMPARABLE_CHARS = 20
_MIN_CANARY_CHARS = 4
_MIN_CANARY_NUMBER = 100
_MAX_LEAVES = 5000
_DENIED_STATUSES = frozenset({401, 403, 404, 405, 410})
_LOGIN_HINT_RE = re.compile(r"log[\s_-]?in|sign[\s_-]?in|auth", re.I)
_PASSWORD_FIELD_RE = re.compile(r"<input[^>]+type=[\"']?password", re.I)
_ERROR_KEYS = frozenset({"error", "errors", "message", "detail", "status", "code"})
_WORD_RE = re.compile(r"[\w@.+-]{6,}")
_SCRIPT_RE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: str

    def header(self, name: str) -> str:
        lowered = name.lower()
        return next((v for k, v in self.headers.items() if k.lower() == lowered), "")


@dataclass(frozen=True)
class AccessResult:
    access: Access
    overlap: float | None = None
    reason: str = ""
    # The owner's values found in the probe's response.
    present: frozenset[str] = frozenset()


def parse_json(body: str) -> Any:
    """The decoded body, or None when it is not JSON."""
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def leaf_values(data: Any, prefix: str = "$") -> dict[str, Any]:
    """Scalar leaves by JSON path, e.g. ``$.items[0].email``; capped for huge bodies."""
    out: dict[str, Any] = {}
    stack: list[tuple[str, Any]] = [(prefix, data)]
    while stack and len(out) < _MAX_LEAVES:
        path, value = stack.pop()
        if isinstance(value, dict):
            items: dict[Any, Any] = value  # pyright: ignore[reportUnknownVariableType]
            stack.extend((f"{path}.{key}", item) for key, item in items.items())
        elif isinstance(value, list):
            elements: list[Any] = value  # pyright: ignore[reportUnknownVariableType]
            stack.extend((f"{path}[{index}]", item) for index, item in enumerate(elements))
        else:
            out[path] = value
    return out


def volatile_paths(first: HttpResponse, second: HttpResponse) -> set[str]:
    """Paths whose values differ between two replays of one request by its owner."""
    a, b = leaf_values(parse_json(first.body)), leaf_values(parse_json(second.body))
    return {path for path in a.keys() | b.keys() if a.get(path) != b.get(path)}


def _distinctive(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        return str(value) if abs(value) >= _MIN_CANARY_NUMBER else None
    text = str(value).strip()
    return text if len(text) >= _MIN_CANARY_CHARS else None


def _words(body: str) -> set[str]:
    """Longer words of a non-JSON body, with scripts, styles and tags removed."""
    text = _TAG_RE.sub(" ", _SCRIPT_RE.sub(" ", body))
    return set(_WORD_RE.findall(text)[:_MAX_LEAVES])


def canaries(response: HttpResponse, volatile: set[str] | None = None) -> set[str]:
    """Distinctive values of a response, minus volatile ones.

    JSON bodies give their scalar leaves; other bodies give their longer words.
    """
    data = parse_json(response.body)
    if data is None:
        return _words(response.body)
    skip = volatile or set()
    return {
        token
        for path, value in leaf_values(data).items()
        if path not in skip and (token := _distinctive(value)) is not None
    }


def response_values(response: HttpResponse) -> set[str]:
    data = parse_json(response.body)
    if data is None:
        return _words(response.body)
    return {str(value).strip() for value in leaf_values(data).values() if value is not None}


def has_password_input(response: HttpResponse) -> bool:
    """A login form, but also any page to set or change a password."""
    return bool(_PASSWORD_FIELD_RE.search(response.body))


def looks_denied(response: HttpResponse) -> bool:
    """401/403/404-style status, a redirect to a login page, or a login form."""
    return refused(response) or has_password_input(response)


def refused(response: HttpResponse) -> bool:
    """``looks_denied`` without the login-form guess, for pages that may hold such a form."""
    if response.status in _DENIED_STATUSES:
        return True
    if 300 <= response.status < 400:
        return bool(_LOGIN_HINT_RE.search(response.header("Location")))
    data = parse_json(response.body)
    if not isinstance(data, dict) or not data:
        return False
    # A 200 whose JSON body is only an error envelope ("200 with an error").
    keys = {str(key) for key in cast("dict[str, Any]", data)}
    return keys <= _ERROR_KEYS and bool(keys & {"error", "errors"})


def classify_access(
    owner: HttpResponse, probe: HttpResponse, volatile: set[str] | None = None
) -> AccessResult:
    """How ``probe`` (same request, another identity) relates to the owner's response."""
    if not 200 <= owner.status < 300:
        return AccessResult("inconclusive", reason=f"owner baseline returned {owner.status}")
    if probe.status >= 500:
        return AccessResult("error", reason=f"probe returned {probe.status}")
    if refused(probe):
        return AccessResult("denied", reason=f"probe returned {probe.status}")
    # A page with a password field is a login page only when it does not show the
    # owner's content: a profile may hold a change-password form, a public page a
    # login box.
    password_page = has_password_input(probe)
    if not 200 <= probe.status < 300:
        return AccessResult("inconclusive", reason=f"probe returned {probe.status}")
    expected = canaries(owner, volatile)
    if not expected:
        # Two empty or tiny bodies are equal without proving anything.
        same = (
            len(owner.body.strip()) >= _MIN_COMPARABLE_CHARS
            and probe.body.strip() == owner.body.strip()
        )
        return AccessResult(
            "same_data" if same else "denied" if password_page else "inconclusive",
            reason="owner response has no distinctive values; compared whole bodies",
        )
    present = expected & response_values(probe)
    overlap = len(present) / len(expected)
    threshold = SAME_DATA_OVERLAP if parse_json(owner.body) is not None else SAME_PAGE_OVERLAP
    access: Access
    if overlap >= threshold:
        access = "same_data"
    elif password_page and overlap < PARTIAL_OVERLAP:
        access = "denied"
    elif overlap >= PARTIAL_OVERLAP:
        # Some of the owner's data leaked, or a shared payload: never "scoped to caller".
        access = "partial_overlap"
    else:
        access = "different_data"
    return AccessResult(
        access,
        round(overlap, 3),
        f"{len(present)}/{len(expected)} owner values present",
        frozenset(present),
    )
