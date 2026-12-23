"""Run a scan behind the local web GUI."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Console

from strix.core.paths import current_folder
from strix.interface.terminal_text import sanitize_terminal_text
from strix.interface.tui.runtime import ScanSession
from strix.interface.web.next_scan import KEPT_OPTIONS, NextScan, Worker
from strix.interface.web.server import CLOSE_NEXT_SCAN, WebServer
from strix.interface.web.setup import ScanSetup
from strix.interface.web.sign_in_again import SignInAgain
from strix.interface.web.signin import open_in_browser


if TYPE_CHECKING:
    import argparse
    import socket

    from strix.interface.app_window import AppWindow

logger = logging.getLogger(__name__)


class WebRuntime(ScanSession):
    """Keeps the scan running until someone quits, however many tabs are open."""

    def __init__(
        self,
        args: argparse.Namespace,
        listener: socket.socket,
        *,
        open_browser: bool,
        worker: Worker | None = None,
        environment: dict[str, str] | None = None,
        window: AppWindow | None = None,
    ) -> None:
        super().__init__(args)
        self._window = window
        self.setup = (
            ScanSetup(self, opens_browser=open_browser) if self.controller.setup_mode else None
        )
        self.sign_in = SignInAgain(self, opens_browser=open_browser)
        self.web = WebServer(
            self.controller,
            listener,
            self.sign_in,
            self.setup,
            close_run=self.close_run,
            token=worker.start.token if worker else window.token if window else "",
        )
        self._listener = listener
        self._worker = worker
        self._environment = environment or dict(os.environ)
        # Set once the scan was closed to set up another one.
        self.following: NextScan | None = None
        self._open_browser = open_browser
        self._sign_in_announced = False
        self._quit_requested = asyncio.Event()
        self._console = Console(file=sys.stdout)

    async def start_from_setup(self) -> None:
        self._environment = dict(os.environ)
        await super().start_from_setup()

    async def on_quit_command(self) -> None:
        # Only run() ends the session. Doing it here would tie the sandbox
        # teardown to the tab that asked, and a second tab would cancel it midway.
        self._drop_following()
        self._quit_requested.set()

    def close_run(self) -> None:
        """End this scan, but keep the page for the next one."""
        if self.controller.setup_mode:
            raise ValueError("There is no scan to close")
        if self.following is not None:
            return
        if self._quit_requested.is_set():
            raise ValueError("amberowl is quitting")
        self.following = NextScan(
            # A copy, because the server closes its own.
            self._listener.dup(),
            self.web.token,
            self._open_browser,
            self._environment,
            {name: getattr(self.args, name, None) for name in KEPT_OPTIONS},
            current_folder(),
        )
        self._quit_requested.set()

    def _drop_following(self) -> None:
        """Quitting wins over a scan that is being closed."""
        if self.following is not None:
            self.following.listener.close()
            self.following = None

    @property
    def _in_window(self) -> bool:
        """Whether the native window shows this scan. The first process has it for all scans."""
        if self._window is not None:
            return not self._window.failed
        return self._worker is not None and self._worker.start.in_window

    def capture_approval(self, event: dict[str, Any]) -> None:
        super().capture_approval(event)
        if event["type"] == "requested":
            summary = sanitize_terminal_text(event.get("summary", ""))
            self._console.print(
                f"Approval needed{'' if self._in_window else ' in the web GUI'}: {summary[:200]}",
                markup=False,
                highlight=False,
            )

    async def _sync_agent_state(self) -> bool:
        changed = await super()._sync_agent_state()
        lost = self.sign_in.snapshot() is not None
        if lost and not self._sign_in_announced:
            self._console.print(
                "The scan is paused until you sign in to the model provider again"
                + ("." if self._in_window else f": {self.web.url}"),
                markup=False,
                highlight=False,
                soft_wrap=True,
            )
        self._sign_in_announced = lost
        return changed

    def _announce(self) -> None:
        if self._in_window:
            if not self._open_browser:
                self._console.print("\nWhat the window does not show yet is at:")
                self._console.print(
                    f"  {self.web.url}", markup=False, highlight=False, soft_wrap=True
                )
            if self._worker is None:
                self._console.print(
                    "\nKeep this terminal open. Close the window or press Ctrl-C to stop the "
                    "scan and quit.\n",
                    style="dim",
                )
            return
        if self._worker is not None:
            self._console.print("\nReady for the next scan, in the page that is open or at:")
            self._console.print(
                f"  {self.web.url}\n", markup=False, highlight=False, soft_wrap=True
            )
            return
        self._console.print("\nweb GUI (preview) at:")
        self._console.print(f"  {self.web.url}", markup=False, highlight=False, soft_wrap=True)
        self._console.print(
            "Anyone with this link can steer and stop the scan. Closing the tab does not stop it.\n"
            "Keep this terminal open. Press Ctrl-C to stop the scan and quit.\n",
            style="dim",
        )
        if self._open_browser:
            open_in_browser(self.web.url)

    async def run(self) -> NextScan | None:
        sync_task: asyncio.Task[None] | None = None
        # Log lines can quote the target. Like the TUI, keep them off the terminal;
        # the console of this class still writes to it.
        with (
            Path(os.devnull).open("a", encoding="utf-8") as sink,
            contextlib.redirect_stdout(sink),
            contextlib.redirect_stderr(sink),
        ):
            try:
                if self.setup is None:
                    self.init_run_state()
                await self.web.start()
                self._announce()
                if self.setup is None:
                    self.start_scan()
                else:
                    self.setup.check_configured()
                sync_task = asyncio.create_task(self.sync_state())
                if self._worker is not None:
                    loop = asyncio.get_running_loop()
                    self._worker.when_left_alone(
                        lambda: loop.call_soon_threadsafe(self._quit_requested.set)
                    )
                if self._window is not None:
                    self._quit_with(self._window)
                await self._quit_requested.wait()
            finally:
                await self._finish(sync_task)
                if self.scan_error is not None and self.following is None:
                    # Also after Ctrl-C, the usual way out: a failed scan must
                    # not be recorded as an interrupted one.
                    raise self.scan_error
        if self.following is None:
            return None
        return replace(self.following, failed=self.scan_error is not None)

    def _quit_with(self, window: AppWindow) -> None:
        loop = asyncio.get_running_loop()

        def quit_now() -> None:
            self._drop_following()
            self._quit_requested.set()

        def closed() -> None:
            with contextlib.suppress(RuntimeError):  # the loop ended meanwhile
                loop.call_soon_threadsafe(quit_now)

        window.when_closed(closed)

    async def _finish(self, sync_task: asyncio.Task[None] | None) -> None:
        # Also after Ctrl-C, so that no tab can ask for another scan now.
        self._quit_requested.set()
        if self.scan_task is not None:
            self._console.print("Stopping the scan...", style="dim")
        teardown = asyncio.create_task(self._tear_down(sync_task))
        try:
            await asyncio.shield(teardown)
        except asyncio.CancelledError:
            # Ctrl-C while already stopping must not cut the sandbox cleanup
            # short. Pressing it again still ends the process at once.
            self._drop_following()
            await teardown
            raise

    async def _tear_down(self, sync_task: asyncio.Task[None] | None) -> None:
        try:
            await self.web.stop_accepting()
            if self.setup is not None:
                self._stop_preparing.set()
                await self.setup.close()
            await self.sign_in.close()
            await self._cancel_tasks(sync_task)
        finally:
            try:
                await self.quit()
            finally:
                if self.following is not None:
                    await self.web.close(CLOSE_NEXT_SCAN)
                else:
                    await self.web.close()


async def run_web_gui(
    args: argparse.Namespace,
    listener: socket.socket,
    *,
    open_browser: bool,
    worker: Worker | None = None,
    environment: dict[str, str] | None = None,
    window: AppWindow | None = None,
) -> NextScan | None:
    """Returns what the next scan needs, or None when someone quit."""
    runtime = WebRuntime(
        args,
        listener,
        open_browser=open_browser,
        worker=worker,
        environment=environment,
        window=window,
    )
    return await runtime.run()
