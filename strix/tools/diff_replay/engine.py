"""Multi-identity diff replay: replay a request as other identities and compare.

For each captured request the engine

1. replays it twice unchanged, as its owner, to get a baseline and to learn
   which JSON fields change on their own (timestamps, CSRF tokens);
2. replays it once per identity, with the owner's credential headers (cookies,
   ``Authorization``, token headers) swapped for that identity's, or removed
   for ``anonymous``;
3. compares each response with the baseline (``strix.core.http_diff``).

An identity is ``anonymous`` or the id of a captured request made *by* that
identity: its credential headers are reused, so no secret ever passes through
the prompt. Before using an identity the engine replays its own request once:
an identity whose session has expired would otherwise look like "access
denied" everywhere and hide real gaps.

The engine is transport-agnostic (``ReplayTransport``) so it runs against Caido
in a scan and against a local app in tests.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import parse_qsl, urlsplit

from strix.core.http_diff import (
    CREDENTIAL_HEADER_RE,
    classify_access,
    looks_denied,
    volatile_paths,
)
from strix.core.replay import (
    SAFE_METHODS,
    Budget,
    CapturedRequest,
    Replayer,
    ReplayTransport,
    SentResponse,
)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


__all__ = [
    "ANONYMOUS",
    "CANDIDATE_VERDICTS",
    "CapturedRequest",
    "ReplayTransport",
    "SentResponse",
    "run_diff_replay",
]

ANONYMOUS = "anonymous"
MAX_REQUESTS = 60
MAX_UNSAFE_REQUESTS = 20

Verdict = Literal[
    "other_identity_gets_owner_data",
    "same_data_without_login",
    "public",
    "enforced",
    "scoped_to_caller",
    "inconclusive",
    "skipped",
]
# Verdicts that become "needs_follow_up" coverage rows.
CANDIDATE_VERDICTS: frozenset[str] = frozenset(
    {"other_identity_gets_owner_data", "same_data_without_login"}
)


def credential_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if CREDENTIAL_HEADER_RE.search(k)}


def swap_identity(headers: dict[str, str], credentials: dict[str, str]) -> dict[str, str]:
    """The request's headers with its credentials replaced by ``credentials``."""
    kept = {k: v for k, v in headers.items() if not CREDENTIAL_HEADER_RE.search(k)}
    return {**kept, **credentials}


def credentials_outside_headers(request: CapturedRequest) -> list[str]:
    """Query or body parameters that look like credentials; they are not swapped."""
    names = [name for name, _ in parse_qsl(urlsplit(request.url).query, keep_blank_values=True)]
    body = request.body.strip()
    if body.startswith("{"):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if isinstance(data, dict):
            names += [str(key) for key in cast("dict[str, Any]", data)]
    elif "=" in body:
        names += [name for name, _ in parse_qsl(body, keep_blank_values=True)]
    return sorted({name for name in names if CREDENTIAL_HEADER_RE.search(name)})


@dataclass
class _Identity:
    label: str
    credentials: dict[str, str]
    alive: bool = True
    note: str = ""


@dataclass
class _Run:
    """A ``Replayer`` that sends a captured request as a named identity."""

    replayer: Replayer

    @property
    def budget(self) -> Budget:
        return self.replayer.budget

    @property
    def allow_unsafe(self) -> bool:
        return self.replayer.allow_unsafe

    async def fetch(self, request_id: str) -> tuple[CapturedRequest | None, str | None]:
        return await self.replayer.fetch(request_id)

    async def send(
        self, request: CapturedRequest, headers: dict[str, str], identity: str
    ) -> SentResponse:
        return await self.replayer.send(
            method=request.method,
            url=request.url,
            headers=headers,
            body=request.body,
            as_identity=identity,
            purpose=(
                f"replay request {request.id} as {identity} to test whether that identity "
                "may perform it"
            ),
        )


async def _load_identity(run: _Run, raw: str) -> _Identity:
    if raw.lower() == ANONYMOUS:
        return _Identity(ANONYMOUS, {})
    label = f"req:{raw}"
    source, error = await run.fetch(raw)
    if source is None:
        return _Identity(label, {}, alive=False, note=error or "request not found")
    credentials = credential_headers(source.headers)
    if not credentials:
        return _Identity(label, {}, alive=False, note="request carries no credentials")
    identity = _Identity(label, credentials)
    if source.method.upper() not in SAFE_METHODS and not run.allow_unsafe:
        identity.note = (
            f"session not checked: its request is a {source.method.upper()}; pass a GET "
            "request made by this identity to check that the session still works"
        )
        return identity
    # Liveness: the identity's own request must still work for it.
    check = await run.send(source, source.headers, label)
    if check.response is None:
        identity.alive, identity.note = False, f"liveness replay failed: {check.error}"
    elif looks_denied(check.response) or check.response.status >= 400:
        identity.alive = False
        identity.note = (
            f"its own request now returns {check.response.status}: session expired? "
            "log in again and pass a fresh request id"
        )
    return identity


def _verdict(results: list[dict[str, Any]]) -> Verdict:
    by_access = {r["identity"]: r["access"] for r in results}
    others = [a for label, a in by_access.items() if label != ANONYMOUS]
    if by_access.get(ANONYMOUS) == "same_data":
        # Everyone gets it: public by design, or authentication is missing.
        return "same_data_without_login"
    if "same_data" in others:
        return "other_identity_gets_owner_data"
    accesses = set(by_access.values())
    if accesses and accesses <= {"denied"}:
        return "enforced"
    if "different_data" in accesses and accesses <= {"denied", "different_data"}:
        return "scoped_to_caller"
    return "inconclusive"


async def _diff_one(
    run: _Run, request: CapturedRequest, identities: list[_Identity]
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "request_id": request.id,
        "method": request.method.upper(),
        "url": request.url,
    }
    owner_credentials = credential_headers(request.headers)
    elsewhere = credentials_outside_headers(request)
    if elsewhere:
        entry["warning"] = (
            f"credentials in the URL or body ({', '.join(elsewhere)}) are not swapped: "
            "every replay may still act as the owner"
        )
    if not owner_credentials:
        if elsewhere:
            return {**entry, "verdict": "inconclusive", "note": "no credential headers to swap"}
        return {**entry, "verdict": "public", "note": "captured without credentials"}
    usable = [
        identity
        for identity in identities
        if identity.alive
        and not (identity.credentials and identity.credentials == owner_credentials)
    ]
    if not usable:
        return {**entry, "verdict": "skipped", "note": "no usable identity other than the owner"}
    first = await run.send(request, request.headers, "owner")
    second = await run.send(request, request.headers, "owner")
    if first.response is None or second.response is None:
        error = first.error or second.error or "no response"
        return {**entry, "verdict": "inconclusive", "note": f"owner baseline failed: {error}"}
    baseline = first.response
    if not 200 <= baseline.status < 300:
        return {
            **entry,
            "verdict": "inconclusive",
            "note": f"owner baseline returned {baseline.status}; nothing to compare",
        }
    volatile = volatile_paths(first.response, second.response)
    results: list[dict[str, Any]] = []
    for identity in usable:
        headers = swap_identity(request.headers, identity.credentials)
        sent = await run.send(request, headers, identity.label)
        if sent.response is None:
            results.append(
                {"identity": identity.label, "access": "inconclusive", "reason": sent.error}
            )
            continue
        access = classify_access(baseline, sent.response, volatile)
        result: dict[str, Any] = {
            "identity": identity.label,
            "access": access.access,
            "status": sent.response.status,
            "reason": access.reason,
        }
        if access.overlap is not None:
            result["overlap"] = access.overlap
        if sent.request_id:
            result["replay_request_id"] = sent.request_id
        results.append(result)
    done = {
        **entry,
        "verdict": _verdict(results),
        "baseline_status": baseline.status,
        "results": results,
    }
    if any(r.get("reason") == "request budget exhausted" for r in results):
        done["partial"] = True
    return done


def _skipped(request_id: str, note: str, request: CapturedRequest | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"request_id": request_id, "verdict": "skipped", "note": note}
    if request is not None:
        entry.update(method=request.method.upper(), url=request.url)
    return entry


async def run_diff_replay(
    transport: ReplayTransport,
    request_ids: list[str],
    identities: list[str],
    *,
    include_unsafe_methods: bool = False,
    approve: Callable[[dict[str, Any]], Awaitable[str | None]] | None = None,
) -> dict[str, Any]:
    """Diff every request in ``request_ids`` across ``identities``; see the module doc."""
    run = _Run(
        Replayer(
            transport,
            approve,
            Budget(MAX_REQUESTS, MAX_UNSAFE_REQUESTS),
            allow_unsafe=include_unsafe_methods,
            tool_name="diff_replay",
        )
    )
    loaded = [
        await _load_identity(run, raw)
        for raw in dict.fromkeys(i.strip() for i in identities if i.strip())
    ]
    targets: list[dict[str, Any]] = []
    for request_id in dict.fromkeys(r.strip() for r in request_ids if r.strip()):
        request, error = await run.fetch(request_id)
        if request is None:
            targets.append(_skipped(request_id, error or "request not found"))
        elif request.method.upper() not in SAFE_METHODS and not include_unsafe_methods:
            note = (
                "state-changing method; pass include_unsafe_methods=true to replay it as "
                "other identities (each replay goes through the action check)"
            )
            targets.append(_skipped(request_id, note, request))
        elif run.budget.exhausted:
            targets.append(_skipped(request_id, "request budget used up", request))
        else:
            targets.append(await _diff_one(run, request, loaded))
    return {
        "identities": [
            {"identity": i.label, "usable": i.alive, **({"note": i.note} if i.note else {})}
            for i in loaded
        ],
        "targets": targets,
        "requests_sent": run.budget.total,
        "budget_exhausted": run.budget.exhausted,
    }
