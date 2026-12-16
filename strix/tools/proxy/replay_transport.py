"""Send captured requests through the scan's Caido proxy and parse the replies.

Used by the replaying tools (``diff_replay``, ``probe_anomalies``): bodies come
back de-chunked and decompressed so they can be compared.
"""

from __future__ import annotations

import asyncio
import zlib
from typing import TYPE_CHECKING

from strix.core.http_diff import HttpResponse
from strix.core.replay import CapturedRequest, SentResponse
from strix.core.scope_policy import request_refusal
from strix.core.secrets_vault import UnknownPlaceholderError, get_vault
from strix.tools.proxy import caido_api
from strix.tools.proxy import tools as proxy_tools


if TYPE_CHECKING:
    from caido_sdk_client import Client


_MAX_BODY_BYTES = 512 * 1024
_REPLAY_TIMEOUT_SECONDS = 60


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    while body:
        size_line, _, rest = body.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return bytes(out) + body  # not chunked after all: keep what is there
        if size == 0:
            break
        out += rest[:size]
        body = rest[size + 2 :]
    return bytes(out)


def _decode_body(body: bytes, headers: dict[str, str]) -> bytes:
    """Undo chunked framing and gzip/deflate, capped at 512 KiB."""
    lowered = {k.lower(): v.lower() for k, v in headers.items()}
    if "chunked" in lowered.get("transfer-encoding", ""):
        body = _dechunk(body)
    encoding = lowered.get("content-encoding", "")
    if encoding in {"gzip", "x-gzip", "deflate"}:
        wbits = 47 if "gzip" in encoding else 15  # 47: gzip or zlib header, auto-detected
        try:
            return zlib.decompressobj(wbits).decompress(body, _MAX_BODY_BYTES)
        except zlib.error:
            return body
    return body[:_MAX_BODY_BYTES]


def parse_response(raw: bytes | None) -> HttpResponse | None:
    """Status, headers and decoded body (up to 512 KiB, so JSON stays parseable)."""
    if not raw:
        return None
    head, _, body = raw.partition(b"\r\n\r\n")
    if not _:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1").splitlines()
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip()] = value.strip()
    return HttpResponse(status, headers, _decode_body(body, headers).decode("utf-8", "replace"))


class CaidoTransport:
    """Fetch captured requests from and replay through the scan's Caido proxy."""

    def __init__(self, client: Client) -> None:
        self._client = client

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        async def _fetch(client: Client) -> CapturedRequest | None:
            result = await caido_api.get_request_with_client(client, request_id, part="request")
            if result is None or result.request.raw is None:
                return None
            raw = result.request.raw.decode("utf-8", errors="replace")
            components = caido_api.parse_raw_request(raw)
            url = caido_api.full_url_from_components(result.request, components, {})
            return CapturedRequest(
                request_id, components["method"], url, components["headers"], components["body"]
            )

        return await proxy_tools.call_caido(self._client, _fetch)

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
        connection, raw = caido_api.build_raw_request(
            method=method, url=url, headers=headers, body=body
        )
        async with asyncio.timeout(_REPLAY_TIMEOUT_SECONDS):
            replay = await proxy_tools.call_caido(
                self._client,
                lambda client: caido_api.replay_send_raw(client, raw=raw, connection=connection),
            )
        response = parse_response(replay.get("response_raw"))
        error = replay.get("error") or (None if response else f"status {replay.get('status')}")
        return SentResponse(response, replay.get("request_id"), error)
