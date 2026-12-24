"""Send captured requests through the scan's proxy and parse the replies.

Used by the replaying tools (``diff_replay``, ``probe_anomalies``). The history holds
readable bodies, so the answers can be compared as they are.
"""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING

from strix.core.http_diff import HttpResponse
from strix.core.replay import CapturedRequest, SentResponse
from strix.core.scope_policy import request_refusal
from strix.core.secrets_vault import UnknownPlaceholderError, get_vault
from strix.tools.proxy.backend import ProxyError
from strix.tools.proxy.message import address, built, parse_request, parse_response


if TYPE_CHECKING:
    from strix.tools.proxy.backend import ProxyBackend


_MAX_BODY_BYTES = 512 * 1024
_REPLAY_TIMEOUT_SECONDS = 90
_NO_TEXT = re.compile("[\udc80-\udcff]")


def compared_response(raw: bytes | None) -> HttpResponse | None:
    """Status, headers and body (up to 512 KiB, so JSON stays parseable)."""
    found = parse_response(raw)
    if found is None:
        return None
    body = found.body[:_MAX_BODY_BYTES].decode("utf-8", "replace")
    return HttpResponse(found.status, found.headers, body)


class ProxyTransport:
    """Fetch captured requests from and replay through the scan's proxy."""

    def __init__(self, client: ProxyBackend) -> None:
        self._client = client

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        result = await self._client.get_exchange(request_id)
        if result is None or result.request_raw is None:
            return None
        if problem := result.why_not_repeatable(new_body=False):
            raise ProxyError(problem)
        request = parse_request(result.request_raw)
        # A byte that is no text would break the files the results are written to.
        path = _NO_TEXT.sub(lambda byte: f"%{ord(byte[0]) - 0xDC00:02X}", request.path)
        url = address(result.request, path)
        return CapturedRequest(request_id, request.method, url, request.headers, request.content)

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        refused = request_refusal(url)
        if refused:
            return SentResponse(None, None, f"not sent: {refused}")
        try:
            url, headers, body = get_vault().substitute_request(url, headers, body)
        except UnknownPlaceholderError as exc:
            return SentResponse(None, None, str(exc))
        refused = request_refusal(url)  # a placeholder in the URL may hide the host or port
        if refused:
            return SentResponse(None, None, "not sent: a secret in the URL points outside scope")
        draft = built(method, url, headers, body)
        async with asyncio.timeout(_REPLAY_TIMEOUT_SECONDS):
            replay = await self._client.replay(draft.request.encode(), draft.target)
        response = compared_response(replay.response_raw)
        status = "DONE" if replay.ok else "ERROR"
        error = replay.error or (None if response else f"status {status}")
        return SentResponse(response, replay.request_id, error)
