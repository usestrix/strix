"""Handle for a Caido bootstrap running concurrently with the scan start.

The Caido sidecar login + project setup costs a couple of seconds of
guest-side polling, and nothing needs the client until the first proxy
tool call (or the first traffic poll). :class:`CaidoBootstrapHandle`
wraps the in-flight bootstrap task so session bring-up can return as
soon as the container is up; consumers resolve the client at first use.

The guest token can expire mid-run. The handle also owns an optional
refresh callable so a caller that hits an authorization error can get a
re-authenticated client (same project) and retry once.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from caido_sdk_client import Client

    RefreshFn = Callable[[Client], Awaitable[Client]]


logger = logging.getLogger(__name__)


class CaidoBootstrapHandle:
    """Resolves to the connected Caido client once the bootstrap finishes.

    A failed bootstrap is surfaced (once) to every ``get()`` caller as the
    original exception; proxy tools degrade to their "client unavailable"
    result instead of the failure killing the scan at bring-up.
    """

    def __init__(self, task: asyncio.Task[Client], refresh: RefreshFn | None = None) -> None:
        self._task = task
        self._refresh = refresh
        self._client: Client | None = None
        self._refresh_lock = asyncio.Lock()
        task.add_done_callback(_log_failure)

    async def get(self) -> Client:
        """Wait for the bootstrap and return the client.

        Shielded so one caller's cancellation (e.g. a tool timeout) does not
        cancel the shared bootstrap for everyone else.
        """
        if self._client is not None:
            return self._client
        client = await asyncio.shield(self._task)
        self._client = client
        return client

    def peek(self) -> Client | None:
        """Return the current client if one is already available."""
        if self._client is not None:
            return self._client
        if self._task.done() and not self._task.cancelled() and self._task.exception() is None:
            return self._task.result()
        return None

    @property
    def can_refresh(self) -> bool:
        """Whether this handle knows how to re-authenticate."""
        return self._refresh is not None

    async def refresh(self) -> Client:
        """Re-authenticate, replace the cached client and close the old one.

        Raises ``RuntimeError`` when no refresh callable was configured; the
        bootstrap itself is never re-run.
        """
        if self._refresh is None:
            raise RuntimeError("Caido client refresh is not configured")
        async with self._refresh_lock:
            current = await self.get()
            refreshed = await self._refresh(current)
            self._client = refreshed
            with contextlib.suppress(Exception):
                await current.aclose()
            logger.info("Caido client refreshed")
            return refreshed

    async def aclose(self) -> None:
        """Cancel an in-flight bootstrap or close the current client."""
        if not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            return
        client = self.peek()
        if client is not None:
            with contextlib.suppress(Exception):
                await client.aclose()


def _log_failure(task: asyncio.Task[Client]) -> None:
    # Nothing else reports a failure when no proxy tool ever calls get(), and
    # Caido rejects all proxied sandbox traffic until the bootstrap succeeds.
    if not task.cancelled() and (exc := task.exception()) is not None:
        logger.error("Caido bootstrap failed", exc_info=exc)
