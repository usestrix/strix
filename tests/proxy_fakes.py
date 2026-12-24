"""The recorded traffic for tests of the tools: a real history, without a sandbox."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from strix.tools.proxy.backend import ReplayOutcome, Target
from strix.tools.proxy.history_store import Answer, HistoryStore, Recording


if TYPE_CHECKING:
    from pathlib import Path


class StoreBackend:
    """Reads and writes the file itself. Replays go nowhere: they get ``answer``."""

    def __init__(self, folder: Path) -> None:
        self.path = folder / "history.db"
        self.sent: list[tuple[bytes, Target]] = []
        self.answer: bytes | None = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        self.error: str | None = None
        self.note: str | None = None

    def add(
        self,
        raw: str | bytes = "GET / HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        response: str | bytes | None = "HTTP/1.1 200 OK\r\n\r\nhello",
        *,
        host: str = "shop.test",
        port: int = 443,
        is_tls: bool = True,
        **more: Any,
    ) -> str:
        """Record an exchange and return its id."""
        raw = raw.encode() if isinstance(raw, str) else raw
        response = response.encode() if isinstance(response, str) else response
        method, _, rest = raw.split(b"\r\n")[0].decode("utf-8", "replace").partition(" ")
        path, _, query = rest.rpartition(" ")[0].partition("?")
        now = time.time()
        answer = Answer(int(response.split()[1]), response, now, 12) if response else None
        entry = Recording(
            **{
                "created_at": now,
                "source": "proxy",
                "host": host,
                "port": port,
                "is_tls": is_tls,
                "method": method,
                "path": path,
                "query": query,
                "raw": raw,
                "answer": answer,
                **more,
            }
        )
        with HistoryStore(self.path) as store:
            return store.record(entry)

    async def replay(self, raw: bytes, target: Target) -> ReplayOutcome:
        self.sent.append((raw, target))
        number = self.add(
            raw,
            self.answer,
            host=target.host,
            port=target.port,
            is_tls=target.is_tls,
            source="replay",
            error=self.error,
        )
        return ReplayOutcome(self.answer is not None, number, self.error, 3, self.answer, self.note)

    def __getattr__(self, name: str) -> Any:
        """Every other call of ``ProxyBackend`` is one of the history."""
        if not hasattr(HistoryStore, name):
            raise AttributeError(name)

        async def call(*args: Any, **kwargs: Any) -> Any:
            with HistoryStore(self.path) as store:
                return getattr(store, name)(*args, **kwargs)

        return call
