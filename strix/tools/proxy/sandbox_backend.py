"""``ProxyBackend`` on the proxy and the history in the sandbox.

``python3 -m owlpellet serve`` runs in the sandbox and answers calls on its input and output. So
the proxy needs no port and no password that a hostile page in the sandbox's browser
could try. Each process works on one call at a time, and one that hangs is ended, so a
call cannot hold up another.

What comes back is data of the sandbox: it is read as JSON and put into the types here,
nothing in it is run. ``-P`` keeps Python from importing modules out of the current folder,
which can hold files of the target.
"""

from __future__ import annotations

import asyncio
import base64
import itertools
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol

from owlpellet.backend import (
    Exchange,
    HistoryPage,
    HistoryRow,
    HistoryScope,
    ProxyError,
    RawRequest,
    ReplayOutcome,
    RequestInfo,
    ResponseInfo,
    Target,
)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from owlpellet.backend import SitemapDepth, SortBy, SortOrder


logger = logging.getLogger(__name__)

_COMMAND = ("/usr/bin/python3", "-P", "-m", "owlpellet", "serve")
_SEARCH_SECONDS = 60
_START_SECONDS = 50
_REPLAY_SECONDS = 75  # connecting, TLS and 30 seconds for the answer
_GRACE_SECONDS = 5  # in which the process should have ended itself
_MAX_ANSWER = 128 << 20
_MAX_IDLE = 8
_MAX_CALLS = 64  # at the same time; more wait


class Channel(Protocol):
    """The input and output of a program in the sandbox. Its methods block."""

    errors: bytes

    def send(self, data: bytes, seconds: float) -> None: ...

    def receive(self, seconds: float) -> bytes:
        """The next piece of its output, or nothing after its end. Without time left, or
        without output in that time, it raises TimeoutError."""

    def close(self) -> None: ...


class _NotBegunError(Exception):
    """The process had ended before it took the call."""


class SandboxBackend:
    def __init__(self, open_channel: Callable[..., Awaitable[Channel]]) -> None:
        self._open_channel = open_channel
        self._idle: list[Channel] = []
        self._numbers = itertools.count(1)
        self._threads = ThreadPoolExecutor(_MAX_CALLS, thread_name_prefix="proxy-call")
        self._ready = False
        self._starting = asyncio.Lock()

    def close(self) -> None:
        """Before the sandbox is removed. Calls that still run end with it."""
        self._threads.shutdown(wait=False)
        while self._idle:
            self._idle.pop().close()

    async def _call(self, method: str, *, seconds: int = _SEARCH_SECONDS, **arguments: Any) -> Any:
        if not self._ready:
            async with self._starting:
                if not self._ready:
                    await self._run("wait", {}, _START_SECONDS)
                    self._ready = True
        return await self._run(method, arguments, seconds)

    async def _run(self, method: str, arguments: dict[str, Any], seconds: int) -> Any:
        call = {
            "id": next(self._numbers),
            "method": method,
            "arguments": arguments,
            "seconds": seconds,
        }
        loop = asyncio.get_running_loop()
        while True:
            try:
                channel, is_new = self._idle.pop(), False
            except IndexError:
                channel, is_new = await self._open_channel(*_COMMAND), True
            try:
                # The thread ends by itself, unless the connection to Docker knows no timeout.
                answer = await asyncio.wait_for(
                    loop.run_in_executor(self._threads, self._ask, channel, call),
                    seconds + 2 * _GRACE_SECONDS,
                )
                break
            except TimeoutError as exc:
                channel.close()
                raise _too_slow(method, seconds) from exc
            except _NotBegunError as exc:
                # An idle process can have been ended by anyone in the sandbox.
                if is_new:
                    raise _failed(method, channel) from exc
        if "error" in answer:
            raise ProxyError(str(answer["error"]))
        if "result" not in answer:
            raise ProxyError(f"The proxy in the sandbox failed at {method}: no result")
        return answer["result"]

    def _ask(self, channel: Channel, call: dict[str, Any]) -> dict[str, Any]:
        """Runs in a thread, also to its end when nobody waits for the answer any more."""
        try:
            answer = _exchange(channel, call)
        except BaseException:
            channel.close()
            raise
        # The first one may have started before the sandbox took the user number of a Linux
        # host, and could then not open the history.
        if call["method"] != "wait" and len(self._idle) < _MAX_IDLE:
            self._idle.append(channel)
        else:
            channel.close()
        return answer

    async def list_requests(
        self,
        *,
        filter_: str | None = None,
        first: int = 50,
        after: str | None = None,
        sort_by: SortBy = "timestamp",
        sort_order: SortOrder = "desc",
        scope_id: str | None = None,
    ) -> HistoryPage:
        found = await self._call(
            "list_requests",
            filter_=filter_,
            first=first,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,
            scope_id=scope_id,
        )
        rows = [
            HistoryRow(row["cursor"], _request(row["request"]), _response(row["response"]))
            for row in found.pop("rows")
        ]
        return HistoryPage(rows=rows, **found)

    async def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        found = await self._call("list_raw_requests", filter_=filter_, first=first)
        return [RawRequest(**{**row, "raw": base64.b64decode(row["raw"])}) for row in found]

    async def get_exchange(self, request_id: str) -> Exchange | None:
        found = await self._call("get_exchange", request_id=request_id)
        if found is None:
            return None
        return Exchange(
            _request(found["request"]),
            _bytes(found["request_raw"]),
            _bytes(found["response_raw"]),
            found["note"],
        )

    async def existing_ids(self, request_ids: list[str]) -> set[str]:
        return set(await self._call("existing_ids", request_ids=request_ids))

    async def replay(self, raw: bytes, target: Target) -> ReplayOutcome:
        found = await self._call(
            "replay",
            seconds=_REPLAY_SECONDS,
            raw=base64.b64encode(raw).decode(),
            target={"host": target.host, "port": target.port, "is_tls": target.is_tls},
        )
        return ReplayOutcome(**{**found, "response_raw": _bytes(found["response_raw"])})

    async def sitemap(
        self,
        *,
        scope_id: str | None = None,
        parent_id: str | None = None,
        depth: SitemapDepth = "DIRECT",
        page: int = 1,
    ) -> dict[str, Any]:
        found: dict[str, Any] = await self._call(
            "sitemap", scope_id=scope_id, parent_id=parent_id, depth=depth, page=page
        )
        return found

    async def sitemap_entry(self, entry_id: str) -> dict[str, Any]:
        found: dict[str, Any] = await self._call("sitemap_entry", entry_id=entry_id)
        return found

    async def list_scopes(self) -> list[HistoryScope]:
        return [HistoryScope(**scope) for scope in await self._call("list_scopes")]

    async def get_scope(self, scope_id: str) -> HistoryScope | None:
        found = await self._call("get_scope", scope_id=scope_id)
        return None if found is None else HistoryScope(**found)

    async def create_scope(
        self, name: str, *, allowlist: list[str] | None = None, denylist: list[str] | None = None
    ) -> HistoryScope:
        return HistoryScope(
            **await self._call("create_scope", name=name, allowlist=allowlist, denylist=denylist)
        )

    async def update_scope(
        self,
        scope_id: str,
        name: str,
        *,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
    ) -> HistoryScope:
        return HistoryScope(
            **await self._call(
                "update_scope",
                scope_id=scope_id,
                name=name,
                allowlist=allowlist,
                denylist=denylist,
            )
        )

    async def delete_scope(self, scope_id: str) -> None:
        await self._call("delete_scope", scope_id=scope_id)


def _exchange(channel: Channel, call: dict[str, Any]) -> dict[str, Any]:
    method, seconds = call["method"], call["seconds"]
    started = time.monotonic()
    deadline = started + seconds + _GRACE_SECONDS
    received = bytearray()
    try:
        channel.send(json.dumps(call).encode() + b"\n", seconds)
        # First an empty line when the call begins, then the answer.
        while len(received) < 2 or not received.endswith(b"\n"):
            piece = channel.receive(deadline - time.monotonic())
            if not piece:
                raise ConnectionError
            received += piece
            if len(received) > _MAX_ANSWER:
                raise ProxyError(f"The answer to {method} is too large")
    except TimeoutError as exc:
        raise _too_slow(method, seconds) from exc
    except OSError as exc:
        if not received:
            raise _NotBegunError from exc
        if time.monotonic() - started >= seconds:
            raise _too_slow(method, seconds) from exc
        raise _failed(method, channel) from exc
    try:
        answer: dict[str, Any] = dict(**json.loads(received))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProxyError(f"The proxy in the sandbox failed at {method}: odd answer") from exc
    if answer.get("id") != call["id"]:  # what another program there wrote, or an old answer
        raise ProxyError(f"The proxy in the sandbox failed at {method}: not its answer")
    return answer


def _failed(method: str, channel: Channel) -> ProxyError:
    said = channel.errors.decode("utf-8", "replace").strip().rpartition("\n")[2][:300]
    return ProxyError(f"The proxy in the sandbox failed at {method}: {said}")


def _too_slow(method: str, seconds: int) -> ProxyError:
    if method == "wait":
        return ProxyError("The proxy in the sandbox did not start")
    if method == "replay":
        return ProxyError(
            f"No answer within {seconds} seconds. The request may have reached the target"
        )
    return ProxyError(
        f"The search took longer than {seconds} seconds. Narrow it with host=, time>=-1h or "
        "path:, and search in request: or response: only together with one of them"
    )


def _bytes(text: str | None) -> bytes | None:
    return None if text is None else base64.b64decode(text)


def _request(found: dict[str, Any]) -> RequestInfo:
    return RequestInfo(**{**found, "created_at": datetime.fromisoformat(found["created_at"])})


def _response(found: dict[str, Any] | None) -> ResponseInfo | None:
    if found is None:
        return None
    return ResponseInfo(**{**found, "created_at": datetime.fromisoformat(found["created_at"])})
