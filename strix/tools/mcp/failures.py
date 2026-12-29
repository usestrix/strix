"""Classify MCP connection failures without retaining sensitive request data."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Literal, cast

import anyio
import httpx
from agents.exceptions import UserError
from mcp.shared.exceptions import McpError


FailureKind = Literal[
    "auth", "permission", "rate_limit", "server", "transport", "timeout", "protocol", "unknown"
]

_PRIORITY: dict[FailureKind, int] = {
    "auth": 0,
    "permission": 1,
    "rate_limit": 2,
    "server": 3,
    "protocol": 4,
    "timeout": 5,
    "transport": 6,
    "unknown": 7,
}
_HTTP_ERROR_RE = re.compile(r"\bHTTP error\s+(\d{3})\b", re.IGNORECASE)
# Fixed messages the SDK substitutes for a transport error it will not retain.
_SDK_TIMEOUT_MESSAGE = "Connection timeout."
_SDK_TRANSPORT_MESSAGES = ("Connection lost.", "Request failed.")
# Ordered: the first matching entry wins, so TimeoutError precedes its base OSError.
_TYPE_KINDS: tuple[
    tuple[type[BaseException] | tuple[type[BaseException], ...], FailureKind, str], ...
] = (
    (httpx.TimeoutException, "timeout", "request timed out"),
    (httpx.TransportError, "transport", "transport error"),
    (McpError, "protocol", "MCP protocol error"),
    (TimeoutError, "timeout", "request timed out"),
    (
        (anyio.BrokenResourceError, anyio.ClosedResourceError, anyio.EndOfStream),
        "transport",
        "stream closed",
    ),
    (OSError, "transport", "connection error"),
)


@dataclass(frozen=True)
class FailureInfo:
    """A non-sensitive description of one connection failure."""

    kind: FailureKind
    status: int | None = None
    reason: str | None = None
    retry_after: float | None = None
    request_method: str | None = None
    request_path: str | None = None

    @property
    def retryable(self) -> bool:
        return self.kind not in {"auth", "permission"}


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value)
        return max(0.0, seconds) if math.isfinite(seconds) else None
    except ValueError:
        pass
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=UTC)
        return max(0.0, (date - datetime.now(UTC)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _from_status(
    status: int,
    reason: str | None = None,
    retry_after: float | None = None,
    *,
    request_method: str | None = None,
    request_path: str | None = None,
) -> FailureInfo:
    if status == 401:
        kind: FailureKind = "auth"
    elif status == 403:
        kind = "permission"
    elif status == 429:
        kind = "rate_limit"
    elif 500 <= status <= 599:
        kind = "server"
    elif 400 <= status <= 499:
        kind = "protocol"
    else:
        kind = "unknown"
    return FailureInfo(
        kind,
        status,
        reason,
        retry_after,
        request_method,
        request_path,
    )


def _from_sdk_message(message: str) -> FailureInfo | None:
    match = _HTTP_ERROR_RE.search(message)
    if match:
        status = int(match.group(1))
        return _from_status(status, f"HTTP {status}")
    if _SDK_TIMEOUT_MESSAGE in message:
        return FailureInfo("timeout", reason="request timed out")
    if any(marker in message for marker in _SDK_TRANSPORT_MESSAGES):
        return FailureInfo("transport", reason="transport error")
    return None


def _direct(exc: BaseException) -> FailureInfo | None:
    if isinstance(exc, httpx.HTTPStatusError):
        response = exc.response
        request = response.request
        return _from_status(
            response.status_code,
            response.reason_phrase,
            _retry_after(response.headers.get("Retry-After")),
            request_method=request.method,
            request_path=request.url.path,
        )
    if isinstance(exc, UserError):
        return _from_sdk_message(str(exc))
    for types, kind, reason in _TYPE_KINDS:
        if isinstance(exc, types):
            return FailureInfo(kind, reason=reason)
    return None


def _related(exc: BaseException) -> list[BaseException]:
    related: list[BaseException] = []
    if isinstance(exc, BaseExceptionGroup):
        group = cast("BaseExceptionGroup[BaseException]", exc)
        related.extend(group.exceptions)
    related.extend(linked for linked in (exc.__cause__, exc.__context__) if linked is not None)
    return related


def _matches(exc: BaseException, seen: set[int]) -> list[FailureInfo]:
    if id(exc) in seen:
        return []
    seen.add(id(exc))
    direct = _direct(exc)
    matches = [direct] if direct is not None else []
    for linked in _related(exc):
        matches.extend(_matches(linked, seen))
    return matches


def _type_names(exc: BaseException) -> str:
    if isinstance(exc, BaseExceptionGroup):
        group = cast("BaseExceptionGroup[BaseException]", exc)
        names = sorted({_type_names(child) for child in group.exceptions})
        return ",".join(names)
    return type(exc).__name__


def classify(exc: BaseException) -> FailureInfo:
    """Return the most specific non-sensitive classification in an exception tree.

    The tree covers exception-group members and chained causes. A failure nothing
    matches keeps only its exception type names, never a message.
    """
    matches = _matches(exc, set())
    if matches:
        return min(matches, key=lambda info: _PRIORITY[info.kind])
    return FailureInfo("unknown", reason=f"unclassified {_type_names(exc)}")


class HttpStatusRecorder:
    """Capture the last non-success response from one HTTP connection.

    A later success clears a recorded 401, so a bearer refreshed and retried
    in the auth flow does not leave a stale auth failure behind.
    """

    def __init__(self) -> None:
        self._failure: FailureInfo | None = None

    async def __call__(self, response: httpx.Response) -> None:
        if 200 <= response.status_code < 300:
            if self._failure is not None and self._failure.kind == "auth":
                self._failure = None
            return
        if not 200 <= response.status_code < 300:
            request = response.request
            self._failure = _from_status(
                response.status_code,
                response.reason_phrase,
                _retry_after(response.headers.get("Retry-After")),
                request_method=request.method,
                request_path=request.url.path,
            )

    def take(self) -> FailureInfo | None:
        failure, self._failure = self._failure, None
        return failure
