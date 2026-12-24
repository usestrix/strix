"""Shared plumbing for tools that replay captured requests: no I/O of its own.

``diff_replay`` (same request, other identities) and ``probe_anomalies`` (other
inputs, same identity) both fetch a captured request, send variants of it
through a ``ReplayTransport``, stay inside a request budget and ask the action
check before every state-changing send. That part lives here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from strix.core.http_diff import HttpResponse


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# The action check sees the body whole up to this size, like ``repeat_request``.
_CHECKED_BODY_CHARS = 64 * 1024


def _printable(body: str) -> str:
    """Bytes that are no text cannot be handed on as JSON. What is sent keeps them."""
    return body.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


@dataclass(frozen=True)
class CapturedRequest:
    id: str
    method: str
    url: str
    headers: dict[str, str]
    body: str


@dataclass(frozen=True)
class SentResponse:
    response: HttpResponse | None
    request_id: str | None = None
    error: str | None = None


class ReplayTransport(Protocol):
    async def fetch(self, request_id: str) -> CapturedRequest | None: ...

    async def send(
        self, method: str, url: str, headers: dict[str, str], body: str
    ) -> SentResponse: ...


def is_unsafe(method: str) -> bool:
    return method.upper() not in SAFE_METHODS


@dataclass
class Budget:
    max_total: int
    max_unsafe: int
    total: int = 0
    unsafe: int = 0
    exhausted: bool = False

    def take(self, *, unsafe: bool) -> bool:
        if self.total >= self.max_total or (unsafe and self.unsafe >= self.max_unsafe):
            self.exhausted = True
            return False
        self.total += 1
        self.unsafe += int(unsafe)
        return True


@dataclass
class Replayer:
    """Fetch and send through a transport, inside a budget, behind the action check."""

    transport: ReplayTransport
    # Called before each send of an unsafe method; returns a refusal or None.
    approve: Callable[[dict[str, Any]], Awaitable[str | None]] | None
    budget: Budget
    allow_unsafe: bool = False
    tool_name: str = "replay"

    async def fetch(self, request_id: str) -> tuple[CapturedRequest | None, str | None]:
        try:
            return await self.transport.fetch(request_id), None
        except Exception as exc:  # noqa: BLE001 - one bad id must not lose the other results
            return None, f"could not load request: {type(exc).__name__}: {exc}"[:300]

    async def send(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: str,
        as_identity: str,
        purpose: str,
    ) -> SentResponse:
        unsafe = is_unsafe(method)
        if unsafe and not self.allow_unsafe:
            return SentResponse(None, error="state-changing method and unsafe replays are off")
        if not self.budget.take(unsafe=unsafe):
            return SentResponse(None, error="request budget exhausted")
        # Ask for plain bodies: compressed ones cannot be compared.
        headers = {k: v for k, v in headers.items() if k.lower() != "accept-encoding"}
        if unsafe and self.approve is not None:
            refusal = await self.approve(
                {
                    "method": method.upper(),
                    "url": url,
                    "host": urlsplit(url).hostname or "",
                    "as_identity": as_identity,
                    "header_names": list(headers),
                    "body": _printable(body[:_CHECKED_BODY_CHARS]),
                    "body_truncated": len(body) > _CHECKED_BODY_CHARS,
                    "purpose": f"{self.tool_name}: {purpose}",
                }
            )
            if refusal is not None:
                return SentResponse(None, error=f"blocked: {refusal}"[:300])
        try:
            return await self.transport.send(method, url, headers, body)
        except Exception as exc:  # noqa: BLE001 - reported per send, the run goes on
            return SentResponse(None, error=f"replay failed: {type(exc).__name__}: {exc}"[:300])
