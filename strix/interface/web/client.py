# Part of amberowl, © 2026 Jakob Kretz.
# Contains code from Strix, © 2025 OmniSecure Inc. (Apache-2.0), modified.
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
from strix.interface.tui.backend.server import (
    TuiBackendServer,
    _CollectionState,  # pyright: ignore[reportPrivateUsage]
)
from strix.interface.web.findings import with_details
from strix.interface.web.folders import list_templates
from strix.interface.web.leads import leads
from strix.interface.web.retest import retest_rows, retest_source
from strix.interface.web.run_list import list_runs
from strix.interface.web.setup import MAX_PATH, SETUP_COMMANDS
from strix.interface.web.sign_in_again import SIGN_IN_COMMANDS
from strix.tools.lead_changes import leads_version
from strix.tools.retest.tools import get_retest_results


if TYPE_CHECKING:
    from collections.abc import Callable

    from aiohttp import web

    from strix.interface.tui.backend.controller import TuiController
    from strix.interface.web.export import ReportExport
    from strix.interface.web.review import Review
    from strix.interface.web.setup import ScanSetup
    from strix.interface.web.sign_in_again import SignInAgain
    from strix.report.state import ReportState

logger = logging.getLogger(__name__)

# viewer.open is left out on purpose: the GUI shows the scan itself.

# The event log goes last and in pieces, see WebClient._send_events.
SHOWN_COLLECTIONS = ("agents", "vulnerabilities")
COLLECTIONS = (*SHOWN_COLLECTIONS, "reviews", "leads", "retest", "events")
EXPORT_COMMAND = "report.export"
TEMPLATES_COMMAND = "report.templates"
# They can take seconds, and an approval must not wait behind them.
_SLOW_COMMANDS = (EXPORT_COMMAND, TEMPLATES_COMMAND)
# Everything the page may ask for. A test compares the page with it.
COMMANDS = (
    SETUP_COMMANDS
    | SIGN_IN_COMMANDS
    | {"agent.send_message", "agent.stop", "approval.decide", "app.quit"}
    | {"review.save", EXPORT_COMMAND, TEMPLATES_COMMAND, "runs.list", "run.close"}
)
# The scan runs on the same loop, so no piece may keep it waiting noticeably.
_PIECE_SECONDS = 0.008
_PIECE_BYTES = 512 * 1024


class TabController:
    """The controller as one tab sees it: same state, fewer commands, no callback of its own.

    ``TuiBackendServer`` registers itself as the controller's only listener. With
    several tabs the last one would silence the others, so the web server
    listens once and wakes every tab.
    """

    def __init__(
        self,
        controller: TuiController,
        review: Review,
        export: ReportExport,
        sign_in: SignInAgain,
        setup: ScanSetup | None = None,
        is_stopping: Callable[[], bool] = lambda: False,
        *,
        close_run: Callable[[], None],
        current_run: Callable[[], str] = lambda: "",
    ) -> None:
        self._controller = controller
        self._close_run = close_run
        self._current_run = current_run
        self._sign_in = sign_in
        self._is_stopping = is_stopping
        self._review = review
        self._export = export
        self._setup = setup

    def set_change_callback(self, _callback: Callable[[], None]) -> None:
        return

    @property
    def review(self) -> Review:
        return self._review

    @property
    def report_state(self) -> ReportState | None:
        return self._controller.report_state

    def snapshot(self) -> dict[str, Any]:
        state = self._controller.snapshot()
        if self._setup is not None and self._controller.setup_mode:
            state["setup"] = self._setup.snapshot()
        state["stopping"] = self._is_stopping()
        state["sign_in"] = self._sign_in.snapshot()
        state["review_error"] = self._review.problem
        state["run"] = self._current_run()
        return state

    def collection(self, name: str) -> list[dict[str, Any]]:
        if name == "reviews":
            return self._review.items()
        if name == "leads":
            return leads()
        if name == "retest":
            return retest_rows(self._controller.report_state)
        items = self._controller.collection(name)
        return [with_details(item) for item in items] if name == "vulnerabilities" else items

    def collection_snapshot(self, name: str) -> tuple[int | None, list[dict[str, Any]]]:
        if name == "events":
            return self._controller.collection_snapshot(name)
        return None, self.collection(name)

    def collection_changes(self, name: str, cursor: int) -> tuple[int, list[dict[str, Any]]]:
        return self._controller.collection_changes(name, cursor)

    def raw_events(self, cursor: int | None) -> tuple[int, list[dict[str, Any]]]:
        """Changed events, or the newest ones for a new tab, not yet projected."""
        if cursor is None:
            return self._controller.live_view.event_snapshot(limit=MAX_TERMINAL_EVENTS)
        next_cursor, events = self._controller.live_view.event_changes_since(cursor)
        return next_cursor, events[-MAX_TERMINAL_EVENTS:]

    async def handle(  # noqa: PLR0911
        self, command: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        if command not in COMMANDS or (self._setup is None and command in SETUP_COMMANDS):
            raise ValueError(f"Command is not available in the web GUI: {command}")
        if self._setup is not None and command in SETUP_COMMANDS:
            return await self._setup.handle(command, payload)
        if command in SIGN_IN_COMMANDS:
            return await self._sign_in.handle(command, payload)
        if command == "review.save":
            return self._review.save(payload)
        if command == EXPORT_COMMAND:
            return await self._export.build(payload)
        if command == TEMPLATES_COMMAND:
            path = payload.get("path", "")
            if not isinstance(path, str) or len(path) > MAX_PATH:
                raise ValueError("This path is too long")
            return await asyncio.to_thread(list_templates, path.strip())
        if command == "runs.list":
            return await asyncio.to_thread(list_runs, self._current_run())
        if command == "run.close":
            self._close_run()
            return {}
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

    def __init__(self, tab: TabController, websocket: web.WebSocketResponse) -> None:
        self._tab = tab
        super().__init__(cast("TuiController", tab))
        self._review = tab.review
        # Compared by number, because comparing all items on every update would be slow.
        self._sent_versions = {"reviews": -1, "leads": -1}
        self._sent_retest: object = None
        self._collections = {name: _CollectionState() for name in COLLECTIONS}
        self._slow_answers: set[asyncio.Task[None]] = set()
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
            for task in self._slow_answers:
                task.cancel()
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

    async def _handle_message(self, raw: bytes) -> tuple[dict[str, Any] | None, str | None]:
        if any(name.encode() in raw for name in _SLOW_COMMANDS) and self._is_slow(raw):
            task = asyncio.create_task(self._answer_later(raw))
            self._slow_answers.add(task)
            task.add_done_callback(self._slow_answers.discard)
            return None, None
        return await super()._handle_message(raw)

    @staticmethod
    def _is_slow(raw: bytes) -> bool:
        with contextlib.suppress(ValueError, RecursionError):
            message: Any = json.loads(raw)
            if isinstance(message, dict):
                return cast("dict[str, Any]", message).get("type") in _SLOW_COMMANDS
        return False

    async def _answer_later(self, raw: bytes) -> None:
        response, _ = await super()._handle_message(raw)
        if response is not None:
            with contextlib.suppress(ConnectionError):
                await self._send_command_response(response)

    async def _flush_updates(self) -> None:
        async with self._sync_lock:
            await self._send_overview()
            await self._send_events()

    async def _send_overview(self) -> None:
        self._review.items()  # loads them as soon as the run has a folder
        await self._send_state_if_changed()
        for name in SHOWN_COLLECTIONS:
            await self._send_collection_if_changed(name)
        for name, version in (("reviews", self._review.version), ("leads", leads_version())):
            if version != self._sent_versions[name]:
                if name == "leads":
                    # Hides secrets in every text, too slow for the loop the scan runs on.
                    await asyncio.to_thread(leads)
                await self._send_collection_if_changed(name)
                self._sent_versions[name] = version
        await self._send_retest()

    async def _send_retest(self) -> None:
        # Few and small results, so comparing them beats a counter in the tool.
        state = self._tab.report_state
        checks = state.retest_checks if state is not None else []
        current = (retest_source(state), get_retest_results(), checks)
        if current != self._sent_retest:
            await self._send_collection_if_changed("retest")
            self._sent_retest = current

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
