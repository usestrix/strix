"""One browser tab, speaking the TUI protocol over a WebSocket."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import TYPE_CHECKING, Any, cast

from aiohttp import WSMsgType

from strix.interface.tui.backend.protocol import PROTOCOL_CAPABILITIES, envelope
from strix.interface.tui.backend.server import TuiBackendServer


if TYPE_CHECKING:
    from collections.abc import Callable

    from aiohttp import web

    from strix.interface.tui.backend.controller import TuiController

logger = logging.getLogger(__name__)

# viewer.open is left out on purpose: the viewer talks to the Strix relay, the GUI never does.
ALLOWED_COMMANDS = frozenset({"agent.send_message", "agent.stop", "approval.decide", "app.quit"})

# The page does not show the event log yet. Projecting a long one for every new
# tab would hold up the scan, which runs on the same loop.
SHOWN_COLLECTIONS = ("agents", "vulnerabilities")


class TabController:
    """The controller as one tab sees it: same state, fewer commands, no callback of its own.

    ``TuiBackendServer`` registers itself as the controller's only listener. With
    several tabs the last one would silence the others, so the web server
    listens once and wakes every tab.
    """

    def __init__(self, controller: TuiController) -> None:
        self._controller = controller

    def set_change_callback(self, _callback: Callable[[], None]) -> None:
        return

    def snapshot(self) -> dict[str, Any]:
        return self._controller.snapshot()

    def collection(self, name: str) -> list[dict[str, Any]]:
        return self._controller.collection(name)

    def collection_snapshot(self, name: str) -> tuple[int | None, list[dict[str, Any]]]:
        return self._controller.collection_snapshot(name)

    def collection_changes(self, name: str, cursor: int) -> tuple[int, list[dict[str, Any]]]:
        return self._controller.collection_changes(name, cursor)

    async def handle(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        if command not in ALLOWED_COMMANDS:
            raise ValueError(f"Command is not available in the web GUI: {command}")
        if command == "approval.decide" and payload.get("approved") is True:
            self._require_shown_in_full(payload.get("approval_id"))
        return await self._controller.handle(command, payload)

    def _require_shown_in_full(self, approval_id: object) -> None:
        """Refuse to approve an action the tab only received a shortened copy of."""
        for item in self._controller.snapshot()["pending_approvals"]:
            if item["approval_id"] == approval_id and not item["truncated"]:
                return
        raise ValueError("Approval is settled, expired or not shown in full")


class WebClient(TuiBackendServer):
    """Reuses revisions, deltas and commands of the TUI backend; only the transport differs."""

    def __init__(self, controller: TuiController, websocket: web.WebSocketResponse) -> None:
        super().__init__(cast("TuiController", TabController(controller)))
        self._websocket = websocket
        self._close_task: asyncio.Task[None] | None = None

    async def serve(self) -> None:
        """Stream state and answer commands until the tab goes away."""
        await self._send(envelope("hello", {"capabilities": list(PROTOCOL_CAPABILITIES)}))
        self.activated = True
        self._broadcast_task = asyncio.create_task(self._broadcast_loop())
        self._broadcast_task.add_done_callback(self._on_broadcast_end)
        self.notify_changed()
        try:
            await self._read_loop()
        finally:
            self.activated = False
            await self.close()
            if self._close_task is not None:
                await self._close_task

    def _on_broadcast_end(self, task: asyncio.Task[None]) -> None:
        """Never leave a frozen page connected: closing makes it reconnect and catch up."""
        if task.cancelled():
            return
        if (error := task.exception()) is not None:
            logger.error("web GUI updates stopped", exc_info=error)
        self._close_socket()

    async def _flush_updates(self) -> None:
        async with self._sync_lock:
            await self._send_state_if_changed()
            for name in SHOWN_COLLECTIONS:
                await self._send_collection_if_changed(name)

    async def _read_frame(self, maximum: int) -> bytes:
        message = await self._websocket.receive()
        if message.type is not WSMsgType.TEXT:
            raise EOFError("web client closed")
        raw = str(message.data).encode("utf-8")
        if len(raw) > maximum:
            raise ConnectionError(f"invalid web client message size: {len(raw)}")
        return raw

    async def _send(self, message: dict[str, Any]) -> None:
        raw = self._encode(message)
        async with self._write_lock:
            await self._websocket.send_str(raw.decode("utf-8"))

    def _close_socket(self) -> None:
        # Both loops call this without awaiting. Closing the WebSocket also ends
        # a pending receive, which lets serve() return and free the tab's slot.
        if self._close_task is None:
            self._close_task = asyncio.create_task(self._close_websocket())

    async def _close_websocket(self) -> None:
        with contextlib.suppress(ConnectionError, RuntimeError):
            await self._websocket.close()
