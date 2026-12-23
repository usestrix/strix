"""The connection of the window to the scan: the WebSocket protocol of the web GUI."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import TYPE_CHECKING, Any, cast

import aiohttp


if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# As in strix.interface.tui.backend.protocol, whose import would load the scan engine.
PROTOCOL_VERSION = 3
MAX_FRAME_BYTES = 8 * 1024 * 1024

CLOSE_ENDED = 1001
CLOSE_UNAUTHORIZED = 4401
CLOSE_NEXT_SCAN = 4410
CLOSE_TOO_MANY_TABS = 4429

# Notices a scan that hangs or is stopped, although the connection stays open.
_HEARTBEAT = 30
_FIRST_RETRY = 0.3
_LAST_RETRY = 5.0
_COLLECTIONS = ("agents", "vulnerabilities")


class CommandError(RuntimeError):
    """The scan refused a command. The message is for the operator."""


def card_key(approval: dict[str, Any]) -> str:
    """Another key means another card: the full text can follow a shortened one."""
    return f"{approval['approval_id']}:{approval['truncated']}"


class Link:
    """Holds what the scan sent and reconnects until the window closes."""

    def __init__(self, port: int, token: str, on_change: Callable[[], None]) -> None:
        self._origin = f"http://127.0.0.1:{port}"
        self._token = token
        self._on_change = on_change
        self._socket: aiohttp.ClientWebSocketResponse | None = None
        self._next_request = 1
        self._answers: dict[str, asyncio.Future[Any]] = {}
        self._welcome = False
        self.connection = "connecting"
        self.problem = ""
        self.state: dict[str, Any] | None = None
        self.items: dict[str, dict[str, dict[str, Any]]] = {name: {} for name in _COLLECTIONS}
        # Answered here, and not yet confirmed by the scan.
        self.answered: set[str] = set()

    async def run(self) -> None:
        delay = _FIRST_RETRY
        # Never through a proxy of the environment: this is the operator's own computer.
        async with aiohttp.ClientSession(trust_env=False) as session:
            while self.connection != "refused":
                code: int | None = None
                self._welcome = False
                try:
                    code = await self._stay_connected(session)
                except (aiohttp.ClientError, OSError, ValueError):
                    logger.debug("no connection to the scan", exc_info=True)
                if self._welcome:
                    delay = _FIRST_RETRY
                self._disconnected(code)
                await asyncio.sleep(delay)
                delay = min(delay * 2, _LAST_RETRY)

    async def _stay_connected(self, session: aiohttp.ClientSession) -> int | None:
        async with session.ws_connect(
            f"{self._origin}/ws",
            origin=self._origin,
            max_msg_size=MAX_FRAME_BYTES,
            heartbeat=_HEARTBEAT,
        ) as socket:
            await socket.send_str(json.dumps({"token": self._token}))
            self._socket = socket
            async for message in socket:
                if message.type is not aiohttp.WSMsgType.TEXT:
                    break
                self._receive(json.loads(message.data))
                self._on_change()
            return socket.close_code

    def _disconnected(self, code: int | None) -> None:
        self._socket = None
        for answer in self._answers.values():
            if not answer.done():
                answer.set_exception(CommandError("The connection to the scan was lost"))
        self._answers.clear()
        self.answered.clear()
        if self.state is not None:
            # Nobody could take an answer now.
            self.state = {**self.state, "pending_approvals": [], "pending_approval_count": 0}
        if code == CLOSE_NEXT_SCAN:
            self.connection, self.state = "closing", None
            for items in self.items.values():
                items.clear()
        elif code == CLOSE_ENDED:
            self.connection = "ended"
        elif code == CLOSE_UNAUTHORIZED:
            self.connection = "refused"
            self.problem = "The scan does not accept this window. Start amberowl again."
        elif code == CLOSE_TOO_MANY_TABS:
            self.connection = "retrying"
            self.problem = "Too many tabs show this scan. Close one, then this window connects."
        elif self.connection not in ("connecting", "closing", "stopping", "ended"):
            self.connection = "retrying"
        self._on_change()

    def _receive(self, message: dict[str, Any]) -> None:
        kind, payload = message["type"], message["payload"]
        if kind == "hello":
            self.connection, self.problem, self._welcome = "open", "", True
        elif kind == "state":
            self._apply_state(payload["state"])
        elif kind.startswith("collection_"):
            self._apply_items(payload)
        elif kind == "command_result":
            answer = self._answers.pop(str(message.get("request_id")), None)
            if answer is None or answer.done():
                return
            if payload["ok"]:
                answer.set_result(payload.get("result"))
            else:
                answer.set_exception(CommandError(str(payload["error"]["message"])))

    def _apply_state(self, state: dict[str, Any]) -> None:
        cards = [card_key(item) for item in state["pending_approvals"]]
        known: list[dict[str, Any]] = self.state["pending_approvals"] if self.state else []
        if cards != [card_key(item) for item in known]:
            self.answered &= {item["approval_id"] for item in state["pending_approvals"]}
        self.state = state
        if state.get("stopping"):
            self.connection = "stopping"

    def _apply_items(self, payload: dict[str, Any]) -> None:
        items = self.items.get(payload["collection"])
        if items is None:
            return
        if "items" in payload:
            if payload.get("cursor") == 0:
                items.clear()
            items.update((item["id"], item) for item in payload["items"])
        for operation in payload.get("operations", ()):
            if operation["op"] == "delete":
                items.pop(operation["id"], None)
            else:
                items[operation["item"]["id"]] = operation["item"]

    async def send(self, command: str, payload: dict[str, Any]) -> Any:
        if self._socket is None or self._socket.closed:
            raise CommandError("Not connected to the scan")
        request = str(self._next_request)
        self._next_request += 1
        answer: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._answers[request] = answer
        message = {
            "version": PROTOCOL_VERSION,
            "type": command,
            "payload": payload,
            "request_id": request,
        }
        try:
            await self._socket.send_str(json.dumps(message))
        except (ConnectionError, aiohttp.ClientError) as exc:
            self._answers.pop(request, None)
            raise CommandError("The connection to the scan was lost") from exc
        return await answer

    async def decide(self, approval_id: str, *, approved: bool, note: str = "") -> None:
        """Answer a card. Raises when the answer did not count, so that nobody believes it did."""
        waiting: list[dict[str, Any]] = self.state["pending_approvals"] if self.state else []
        approval = next((item for item in waiting if item["approval_id"] == approval_id), None)
        if approval_id in self.answered:
            return
        if approval is None:
            raise CommandError("The request is settled or has expired")
        if approved and approval["truncated"]:
            raise CommandError("The action is not shown in full")
        self.answered.add(approval_id)
        self._on_change()
        payload = {"approval_id": approval_id, "approved": approved}
        try:
            await self.send("approval.decide", {**payload, "note": note} if note else payload)
        except CommandError:
            self.answered.discard(approval_id)
            raise
        finally:
            self._on_change()


def read_start(line: str) -> tuple[int, str]:
    """Port and token, from the pipe of the process that runs the scan."""
    start: Any = None
    with contextlib.suppress(ValueError):
        start = json.loads(line)
    if not isinstance(start, dict):
        raise ValueError("amberowl app opens this window")  # noqa: TRY004
    fields = cast("dict[str, Any]", start)
    return int(fields["port"]), str(fields["token"])
