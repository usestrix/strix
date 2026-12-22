"""Run a scan behind the local web GUI."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Console

from strix.interface.terminal_text import sanitize_terminal_text
from strix.interface.tui.runtime import ScanSession
from strix.interface.web.server import WebServer
from strix.interface.web.setup import ScanSetup
from strix.interface.web.sign_in_again import SignInAgain
from strix.interface.web.signin import open_in_browser


if TYPE_CHECKING:
    import argparse
    import socket

logger = logging.getLogger(__name__)


class WebRuntime(ScanSession):
    """Keeps the scan running until someone quits, however many tabs are open."""

    def __init__(
        self, args: argparse.Namespace, listener: socket.socket, *, open_browser: bool
    ) -> None:
        super().__init__(args)
        self.setup = (
            ScanSetup(self, opens_browser=open_browser) if self.controller.setup_mode else None
        )
        self.sign_in = SignInAgain(self, opens_browser=open_browser)
        self.web = WebServer(self.controller, listener, self.sign_in, self.setup)
        self._open_browser = open_browser
        self._sign_in_announced = False
        self._quit_requested = asyncio.Event()
        self._console = Console(file=sys.stdout)

    async def on_quit_command(self) -> None:
        # Only run() ends the session. Doing it here would tie the sandbox
        # teardown to the tab that asked, and a second tab would cancel it midway.
        self._quit_requested.set()

    def capture_approval(self, event: dict[str, Any]) -> None:
        super().capture_approval(event)
        if event["type"] == "requested":
            summary = sanitize_terminal_text(event.get("summary", ""))
            self._console.print(
                f"Approval needed in the web GUI: {summary[:200]}", markup=False, highlight=False
            )

    async def _sync_agent_state(self) -> bool:
        changed = await super()._sync_agent_state()
        lost = self.sign_in.snapshot() is not None
        if lost and not self._sign_in_announced:
            self._console.print(
                f"The scan is paused until you sign in to the model provider again: {self.web.url}",
                markup=False,
                highlight=False,
                soft_wrap=True,
            )
        self._sign_in_announced = lost
        return changed

    def _announce(self) -> None:
        self._console.print("\nweb GUI (preview) at:")
        self._console.print(f"  {self.web.url}", markup=False, highlight=False, soft_wrap=True)
        self._console.print(
            "Anyone with this link can steer and stop the scan. Closing the tab does not stop it.\n"
            "Keep this terminal open. Press Ctrl-C to stop the scan and quit.\n",
            style="dim",
        )
        if self._open_browser:
            open_in_browser(self.web.url)

    async def run(self) -> None:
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
                await self._quit_requested.wait()
            finally:
                await self._finish(sync_task)
                if self.scan_error is not None:
                    # Also after Ctrl-C, the usual way out: a failed scan must
                    # not be recorded as an interrupted one.
                    raise self.scan_error

    async def _finish(self, sync_task: asyncio.Task[None] | None) -> None:
        if self.scan_task is not None:
            self._console.print("Stopping the scan...", style="dim")
        teardown = asyncio.create_task(self._tear_down(sync_task))
        try:
            await asyncio.shield(teardown)
        except asyncio.CancelledError:
            # Ctrl-C while already stopping must not cut the sandbox cleanup
            # short. Pressing it again still ends the process at once.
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
                await self.web.close()


async def run_web_gui(
    args: argparse.Namespace, listener: socket.socket, *, open_browser: bool
) -> None:
    await WebRuntime(args, listener, open_browser=open_browser).run()
