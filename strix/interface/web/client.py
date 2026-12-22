"""One browser tab, speaking the TUI protocol over a WebSocket."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from typing import TYPE_CHECKING, Any, cast

from aiohttp import WSMsgType

from strix.interface.tui.backend.projection import (
    MAX_TERMINAL_EVENTS,
    collection_item_projection,
)
from strix.interface.tui.backend.protocol import PROTOCOL_CAPABILITIES, envelope
from strix.interface.tui.backend.server import TuiBackendServer
from strix.interface.web.setup import SETUP_COMMANDS


if TYPE_CHECKING:
    from collections.abc import Callable

    from aiohttp import web

    from strix.interface.tui.backend.controller import TuiController
    from strix.interface.web.setup import ScanSetup

logger = logging.getLogger(__name__)

# viewer.open is left out on purpose: the viewer talks to the Strix relay, the GUI never does.
ALLOWED_COMMANDS = frozenset({"agent.send_message", "agent.stop", "approval.decide", "app.quit"})

# The event log goes last and in pieces, see WebClient._send_events.
SHOWN_COLLECTIONS = ("agents", "vulnerabilities")
# The scan runs on the same loop, so no piece may keep it waiting noticeably.
_PIECE_SECONDS = 0.008
_PIECE_BYTES = 512 * 1024


class TabController:
    """The controller as one tab sees it: same state, fewer commands, no callback of its own.

    ``TuiBackendServer`` registers itself as the controller's only listener. With
    several tabs the last one would silence the others, so the web server
    listens once and wakes every tab.
    """

    def __init__(self, controller: TuiController, setup: ScanSetup | None = None) -> None:
        self._controller = controller
        self._setup = setup

    def set_change_callback(self, _callback: Callable[[], None]) -> None:
        return

    def snapshot(self) -> dict[str, Any]:
        state = self._controller.snapshot()
        if self._setup is not None and self._controller.setup_mode:
            state["setup"] = self._setup.snapshot()
        return state

    def collection(self, name: str) -> list[dict[str, Any]]:
        return self._controller.collection(name)

    def collection_snapshot(self, name: str) -> tuple[int | None, list[dict[str, Any]]]:
        return self._controller.collection_snapshot(name)

    def collection_changes(self, name: str, cursor: int) -> tuple[int, list[dict[str, Any]]]:
        return self._controller.collection_changes(name, cursor)

    def raw_events(self, cursor: int | None) -> tuple[int, list[dict[str, Any]]]:
        """Changed events, or the newest ones for a new tab, not yet projected."""
        if cursor is None:
            return self._controller.live_view.event_snapshot(limit=MAX_TERMINAL_EVENTS)
        next_cursor, events = self._controller.live_view.event_changes_since(cursor)
        return next_cursor, events[-MAX_TERMINAL_EVENTS:]

    async def handle(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self._setup is not None and command in SETUP_COMMANDS:
            return await self._setup.handle(command, payload)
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

    def __init__(
        self,
        controller: TuiController,
        websocket: web.WebSocketResponse,
        setup: ScanSetup | None = None,
    ) -> None:
        self._tab = TabController(controller, setup)
        super().__init__(cast("TuiController", self._tab))
        self._event_cursor: int | None = None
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
            await self._send_overview()
            await self._send_events()

    async def _send_overview(self) -> None:
        await self._send_state_if_changed()
        for name in SHOWN_COLLECTIONS:
            await self._send_collection_if_changed(name)

    async def _resync_collection(self, name: str) -> None:
        if name != "events":
            await super()._resync_collection(name)
            return
        async with self._sync_lock:
            self._event_cursor = None
        self.notify_changed()

    async def _send_events(self) -> None:
        """Send new and changed events, newest first, without holding up scan or approvals.

        The page orders events by their number. A change made while this runs is
        past the cursor taken here, so the next flush sends that event again.
        """
        cursor, remaining = self._tab.raw_events(self._event_cursor)
        if cursor == self._event_cursor:
            return
        first = self._event_cursor is None
        changed_meanwhile = False
        while remaining or first:
            piece = self._next_piece(remaining)
            await self._send(
                envelope(
                    "collection_delta",
                    {
                        "collection": "events",
                        "reset": first,
                        "operations": piece,
                        "done": not remaining,
                    },
                )
            )
            first = False
            await asyncio.sleep(0)
            if self._broadcast_event.is_set():
                self._broadcast_event.clear()
                changed_meanwhile = True
                await self._send_overview()
        self._event_cursor = cursor
        if changed_meanwhile:
            self._broadcast_event.set()

    @staticmethod
    def _next_piece(remaining: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Take events off the end until the piece is big or took long enough."""
        operations: list[dict[str, Any]] = []
        size = 0
        deadline = time.perf_counter() + _PIECE_SECONDS
        while remaining and size < _PIECE_BYTES and time.perf_counter() < deadline:
            item = collection_item_projection(remaining.pop())
            size += len(json.dumps(item, default=str))
            operations.append({"op": "upsert", "item": item})
        return operations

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
