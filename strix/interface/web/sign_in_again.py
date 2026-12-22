"""Renew a lost sign-in while the scan waits for it."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from functools import cached_property
from typing import TYPE_CHECKING, Any, cast

from botocore.session import Session

from strix.interface.web.setup import flag
from strix.interface.web.signin import sign_in_to_aws, sign_in_to_chatgpt
from strix.llm.provider_errors import SIGN_IN_LOST


if TYPE_CHECKING:
    from collections.abc import Coroutine

    from strix.interface.tui.runtime import ScanSession
    from strix.llm.provider_errors import SignInLoss

logger = logging.getLogger(__name__)

SIGN_IN_COMMANDS = frozenset({"signin.start", "signin.cancel", "signin.resume"})


class SignInAgain:
    """One sign-in at a time, whichever tab asks. The page chooses only how, never which profile."""

    def __init__(self, session: ScanSession, *, opens_browser: bool = False) -> None:
        self._opens_browser = opens_browser
        self._session = session
        self._controller = session.controller
        self._coordinator = session.coordinator
        self._task: asyncio.Task[None] | None = None
        self._shown: dict[str, str] | None = None
        self._error = ""
        self._closed = False

    @property
    def _lost(self) -> SignInLoss | None:
        reason = self._coordinator.pause_reason
        scan = self._session.scan_task
        # Not the scan state: that follows the root agent, while others may still wait.
        if reason not in SIGN_IN_LOST or scan is None or scan.done():
            return None
        return reason

    @cached_property
    def _aws_profile(self) -> str:
        """The profile the scan uses, looked up the way LiteLLM and botocore do."""
        name = os.environ.get("AWS_PROFILE_NAME")
        return name or cast("Any", Session()).get_config_variable("profile") or "default"

    def snapshot(self) -> dict[str, Any] | None:
        lost = self._lost
        if lost is None:
            self._error = ""
            return None
        return {
            "service": "aws" if lost == "aws_signed_out" else "chatgpt",
            "aws_profile": self._aws_profile if lost == "aws_signed_out" else "",
            "signing_in": self._task is not None,
            "sign_in": self._shown,
            "error": self._error,
        }

    async def handle(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        lost = self._lost
        if lost is None or self._closed:
            raise RuntimeError("The scan is not waiting for a sign-in")
        if command == "signin.start":
            if self._task is not None:
                raise RuntimeError("A sign-in is already running")
            self._begin(lost, device_code=flag(payload, "device_code"))
            return {}
        if self._task is not None:
            self._task.cancel()
        if command == "signin.resume":
            await self._resume()
        return {}

    def _begin(self, lost: SignInLoss, *, device_code: bool) -> None:
        step = (
            sign_in_to_aws(
                self._aws_profile, self._show, opens=self._opens_browser, device_code=device_code
            )
            if lost == "aws_signed_out"
            else sign_in_to_chatgpt(self._show, opens=self._opens_browser)
        )
        self._error = ""
        self._task = asyncio.create_task(self._run(step))
        # Not in _run: a task cancelled before its first step never gets there.
        self._task.add_done_callback(lambda _task: self._finished(step))
        self._controller.notify_changed()

    async def _run(self, step: Coroutine[Any, Any, None]) -> None:
        try:
            await step
        except ValueError as exc:
            self._error = str(exc)
        except Exception:
            logger.exception("signing in again failed")
            self._error = "The sign-in failed. The log of this run has the details."
        else:
            await self._resume()

    async def _resume(self) -> None:
        """Let the waiting calls go out again; if the sign-in is still bad, they pause again."""
        self._error = ""
        if self._lost is not None:
            await self._coordinator.lift_provider_pause()
        self._controller.notify_changed()

    def _show(self, url: str, code: str) -> None:
        self._shown = {"url": url, "code": code}
        self._controller.notify_changed()

    def _finished(self, step: Coroutine[Any, Any, None]) -> None:
        step.close()
        self._shown = None
        self._task = None
        self._controller.notify_changed()

    async def close(self) -> None:
        self._closed = True
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
