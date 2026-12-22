"""Loopback HTTP and WebSocket server behind ``strix gui``.

The scanned application may itself run on another port of this machine, and
browsers send cookies to every port of a host. So there is no cookie: the token
travels in the URL fragment, which is never sent to a server, and the page
presents it as the first WebSocket message. The static files hold no scan data.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import socket
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from aiohttp import WSCloseCode, WSMsgType, web

from strix.interface.tui.backend.protocol import MAX_COMMAND_BYTES
from strix.interface.web.client import TabController, WebClient
from strix.interface.web.export import ReportExport
from strix.interface.web.past_runs import PastRuns, PastTab
from strix.interface.web.review import Review


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from strix.interface.tui.backend.controller import TuiController
    from strix.interface.web.setup import ScanSetup
    from strix.interface.web.sign_in_again import SignInAgain

logger = logging.getLogger(__name__)

LOOPBACK = "127.0.0.1"
MAX_TABS = 4
MAX_PENDING_AUTH = 8
AUTH_TIMEOUT = 5.0
CLOSE_UNAUTHORIZED = 4401
CLOSE_NO_SUCH_RUN = 4404
CLOSE_AUTH_TIMEOUT = 4408
# The page waits for the next process and starts over.
CLOSE_NEXT_SCAN = 4410
CLOSE_TOO_MANY_TABS = 4429

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_STATIC_FILES = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/app.css": ("app.css", "text/css"),
    "/icon.png": ("icon.png", "image/png"),
}
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def bind_loopback(port: int) -> socket.socket:
    """Reserve the port. Raises OSError when it is taken."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LOOPBACK, port))
        # Without listening, Linux would let a second process take the same port.
        listener.listen()
    except BaseException:
        listener.close()
        raise
    return listener


class WebServer:
    """Serve one scan to the browser tabs that hold the token."""

    def __init__(
        self,
        controller: TuiController,
        listener: socket.socket,
        sign_in: SignInAgain,
        setup: ScanSetup | None = None,
        *,
        close_run: Callable[[], None],
        token: str = "",
    ) -> None:
        self._controller = controller
        self._sign_in = sign_in
        self._setup = setup
        self._close_run = close_run
        self._review = Review(lambda: controller.report_state, self.notify_changed)
        self._export = ReportExport(lambda: controller.report_state, self._review)
        self._past_runs = PastRuns(self.notify_changed)
        self._listener = listener
        self._token = token or secrets.token_urlsafe(32)
        port = int(listener.getsockname()[1])
        self._hosts = frozenset({f"{LOOPBACK}:{port}", f"localhost:{port}"})
        self._base_url = f"http://{LOOPBACK}:{port}/"
        self._clients: set[WebClient] = set()
        self._websockets: set[web.WebSocketResponse] = set()
        self._pending_auth = 0
        self._closing = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._runner: web.AppRunner | None = None
        self._site: web.SockSite | None = None
        controller.set_change_callback(self.notify_changed)

    @property
    def url(self) -> str:
        """Link for the operator. Whoever has it can steer and stop the scan."""
        return f"{self._base_url}#token={self._token}"

    @property
    def token(self) -> str:
        return self._token

    @property
    def tab_count(self) -> int:
        return len(self._clients)

    def notify_changed(self) -> None:
        """Wake every tab. Report tools call this from worker threads."""
        if self._loop is not None and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._wake_tabs)

    def _wake_tabs(self) -> None:
        for client in self._clients:
            client.notify_changed()

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        app = web.Application(middlewares=[self._check_host])
        app.on_response_prepare.append(self._add_security_headers)
        for path in _STATIC_FILES:
            app.router.add_get(path, self._static)
        app.router.add_get("/ws", self._websocket)
        app.router.add_get("/report/{ticket}", self._report, allow_head=False)
        self._runner = web.AppRunner(
            app, handle_signals=False, access_log=None, shutdown_timeout=2.0
        )
        await self._runner.setup()
        self._site = web.SockSite(self._runner, self._listener)
        await self._site.start()

    async def stop_accepting(self) -> None:
        """Take no new tabs; open ones keep watching the scan wind down."""
        self._closing = True
        self.notify_changed()
        if self._site is not None:
            await self._site.stop()
            self._site = None

    async def close(self, code: int = WSCloseCode.GOING_AWAY) -> None:
        await self.stop_accepting()
        await asyncio.gather(
            *(ws.close(code=code) for ws in tuple(self._websockets)),
            return_exceptions=True,
        )
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
        self._listener.close()

    @web.middleware
    async def _check_host(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        # A page that rebinds its own DNS name to 127.0.0.1 still sends that name here.
        if request.headers.get("Host", "").lower() not in self._hosts:
            raise web.HTTPForbidden(text="Unknown host")
        return await handler(request)

    @staticmethod
    async def _add_security_headers(_request: web.Request, response: web.StreamResponse) -> None:
        response.headers.update(_SECURITY_HEADERS)

    @staticmethod
    async def _static(request: web.Request) -> web.Response:
        name, content_type = _STATIC_FILES[request.path]
        return web.Response(
            body=(_STATIC_DIR / name).read_bytes(),
            content_type=content_type,
            charset="utf-8" if content_type.startswith("text/") else None,
        )

    async def _report(self, request: web.Request) -> web.Response:
        """Hand out an exported report. Its random ticket stands in for the token."""
        ticket = request.match_info["ticket"]
        exports = [self._export, *self._past_runs.exports()]
        report = next((found for export in exports if (found := export.find(ticket))), None)
        if report is None:
            raise web.HTTPNotFound(text="This download has expired. Export the report again.")
        # Never a type the browser would show: the HTML report must not run in this origin.
        return web.Response(
            body=report.content,
            content_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{report.name}"'},
        )

    async def _websocket(self, request: web.Request) -> web.StreamResponse:
        host = request.headers["Host"].lower()
        if request.headers.get("Origin", "").lower() != f"http://{host}":
            raise web.HTTPForbidden(text="Unknown origin")
        if self._closing or self._pending_auth >= MAX_PENDING_AUTH:
            raise web.HTTPServiceUnavailable(text="Try again")
        self._pending_auth += 1
        websocket = web.WebSocketResponse(
            heartbeat=30.0, max_msg_size=MAX_COMMAND_BYTES, compress=False
        )
        try:
            await websocket.prepare(request)
            self._websockets.add(websocket)
            refusal, run_name = await self._authorize(websocket)
        except BaseException:
            self._websockets.discard(websocket)
            raise
        finally:
            self._pending_auth -= 1
        try:
            if refusal is not None:
                await websocket.close(code=refusal)
            elif len(self._clients) >= MAX_TABS:
                await websocket.close(code=CLOSE_TOO_MANY_TABS)
            else:
                await self._serve_tab(websocket, run_name)
        finally:
            self._websockets.discard(websocket)
        return websocket

    def _current_run(self) -> str:
        state = self._controller.report_state
        return str(state.run_name) if state is not None else ""

    def _needs_someone(self) -> bool:
        return (
            bool(self._controller.snapshot()["pending_approval_count"])
            or self._sign_in.snapshot() is not None
        )

    async def _serve_tab(self, websocket: web.WebSocketResponse, run_name: str) -> None:
        if not run_name or run_name == self._current_run():
            await self._serve_client(
                websocket,
                TabController(
                    self._controller,
                    self._review,
                    self._export,
                    self._sign_in,
                    self._setup,
                    lambda: self._closing,
                    close_run=self._close_run,
                    current_run=self._current_run,
                ),
            )
            return
        try:
            run = await self._past_runs.open(run_name)
        except Exception:
            # Its files can be damaged in any way, and the page says that it cannot be shown.
            logger.exception("could not open the scan %s", run_name)
            await websocket.close(code=CLOSE_NO_SUCH_RUN)
            return
        try:
            tab = PastTab(
                run,
                self._sign_in,
                lambda: self._closing,
                current_run=self._current_run,
                needs_someone=self._needs_someone,
                on_start_page=lambda: self._controller.setup_mode,
            )
            await self._serve_client(websocket, tab)
        finally:
            self._past_runs.close(run)

    async def _serve_client(self, websocket: web.WebSocketResponse, tab: TabController) -> None:
        if len(self._clients) >= MAX_TABS:  # others may have connected while a scan was read
            await websocket.close(code=CLOSE_TOO_MANY_TABS)
            return
        client = WebClient(tab, websocket)
        self._clients.add(client)
        try:
            await client.serve()
        except ConnectionError:
            logger.debug("web GUI tab disconnected")
        finally:
            self._clients.discard(client)

    async def _authorize(self, websocket: web.WebSocketResponse) -> tuple[int | None, str]:
        """Read the token and the earlier scan to show, if any.

        Returns the close code when the tab may not connect.
        """
        try:
            message = await asyncio.wait_for(websocket.receive(), timeout=AUTH_TIMEOUT)
        except TimeoutError:
            return CLOSE_AUTH_TIMEOUT, ""
        if message.type is not WSMsgType.TEXT:
            return CLOSE_UNAUTHORIZED, ""
        body: Any = None
        with contextlib.suppress(ValueError, RecursionError):
            body = json.loads(message.data)
        fields = cast("dict[str, Any]", body) if isinstance(body, dict) else {}
        token: object = fields.get("token")
        if isinstance(token, str) and secrets.compare_digest(
            token.encode("utf-8", "replace"), self._token.encode()
        ):
            return None, str(fields.get("run") or "")
        return CLOSE_UNAUTHORIZED, ""
