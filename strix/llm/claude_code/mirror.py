"""The durable transcript of a Claude Code agent (design §4.1, §4.2, §6.2).

With Claude Code the model's context is the CLI's own transcript, but Strix still
needs its SQLite session: the viewer and the TUI replay it, children inherit it as
``parent_history`` (``ToolContext.turn_input``), and the coordinator writes mailbox
items and recovery nudges into it. :class:`MirrorSession` is that session, written
incrementally by the engine in the SDK's input-item format, plus a *delivery
watermark*: the user items the CLI has already seen, so each cycle sends exactly the
user items written since the last one.
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, cast

from strix.core.sessions import _PooledConnectionSession
from strix.credentials.redactor import redact_value
from strix.llm.claude_code.tool_bridge import note_session_items


if TYPE_CHECKING:
    import sqlite3
    from pathlib import Path

    from agents.items import TResponseInputItem


logger = logging.getLogger(__name__)

__all__ = ["DELIVERED_INLINE_TABLE", "DELIVERY_TABLE", "MirrorSession", "bridged_tool_call"]

DELIVERY_TABLE = "claude_code_delivery"
DELIVERED_INLINE_TABLE = "claude_code_delivered_inline"

# The mirror whose agent is running the current bridged tool call. Set by the engine
# around ``StrixMcpBridge.handle``. A child agent's task is created inside its
# parent's ``create_agent`` call and inherits this context, so writes are matched
# against the owning mirror rather than "any bridged call".
_active_mirror: ContextVar[MirrorSession | None] = ContextVar(
    "strix_claude_code_active_mirror", default=None
)


class bridged_tool_call:  # noqa: N801 - used as a context manager, like contextlib helpers
    """Mark the current context as running a bridged tool call for ``mirror``'s agent."""

    def __init__(self, mirror: MirrorSession | None) -> None:
        self._mirror = mirror
        self._token: Any = None

    def __enter__(self) -> None:
        self._token = _active_mirror.set(self._mirror)

    def __exit__(self, *_exc: object) -> None:
        _active_mirror.reset(self._token)


class MirrorSession(_PooledConnectionSession):
    """An agent's SQLite session that also tracks what Claude Code has been sent."""

    def __init__(self, session_id: str, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        super().__init__(session_id=session_id, db_path=db_path)
        with self._locked_connection() as conn:
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS {DELIVERY_TABLE} ("
                "session_id TEXT PRIMARY KEY, delivered_id INTEGER NOT NULL)"
            )
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS {DELIVERED_INLINE_TABLE} ("
                "session_id TEXT NOT NULL, message_id INTEGER NOT NULL, "
                "PRIMARY KEY (session_id, message_id))"
            )
            conn.commit()

    # -- writes ---------------------------------------------------------------------------

    def _insert_returning_ids(
        self, items: list[TResponseInputItem], *, delivered_inline: bool = False
    ) -> list[int]:
        with self._locked_connection() as conn:
            self._insert_items(conn, items)
            rows = conn.execute(
                f"SELECT id FROM {self.messages_table} WHERE session_id = ? "  # noqa: S608  # nosec B608 - constant table names
                "ORDER BY id DESC LIMIT ?",
                (self.session_id, len(items)),
            ).fetchall()
            ids = sorted(int(row[0]) for row in rows)
            if delivered_inline and ids:
                conn.executemany(
                    f"INSERT OR IGNORE INTO {DELIVERED_INLINE_TABLE} "  # noqa: S608  # nosec B608 - constant table names
                    "(session_id, message_id) VALUES (?, ?)",
                    [(self.session_id, msg_id) for msg_id in ids],
                )
            conn.commit()
        return ids

    async def add_items(self, items: list[TResponseInputItem]) -> None:
        if not items:
            return
        safe_items = [cast("TResponseInputItem", redact_value(item)) for item in items]
        inline = _active_mirror.get() is self
        await asyncio.to_thread(self._insert_returning_ids, safe_items, delivered_inline=inline)
        if inline:
            # Written during this agent's own tool call (``wait_for_user`` or
            # ``consume_pending`` draining the mailbox): the bridge delivers it in the
            # tool result, and the persisted inline table ensures even a resumed run
            # never duplicates or drops it.
            note_session_items(safe_items)

    async def record(self, items: list[TResponseInputItem]) -> None:
        """Append what the engine itself observed (model output, tool calls and results,
        compaction checkpoints, input it sent directly). Never pending, never part of a
        tool's inline delivery."""
        if items:
            # Mark any recorded ``role=="user"`` items (e.g. PostCompact checkpoints) as
            # already delivered so ``take_pending`` never re-sends them to Claude Code.
            has_user = any(isinstance(i, dict) and i.get("role") == "user" for i in items)
            await asyncio.to_thread(self._insert_returning_ids, items, delivered_inline=has_user)

    def _clear_delivery_sync(self) -> None:
        with self._locked_connection() as conn:
            conn.execute(
                f"DELETE FROM {DELIVERY_TABLE} WHERE session_id = ?",  # noqa: S608  # nosec B608 - constant table names
                (self.session_id,),
            )
            conn.execute(
                f"DELETE FROM {DELIVERED_INLINE_TABLE} WHERE session_id = ?",  # noqa: S608  # nosec B608 - constant table names
                (self.session_id,),
            )
            conn.commit()

    async def clear_session(self) -> None:
        await super().clear_session()
        await asyncio.to_thread(self._clear_delivery_sync)

    # -- delivery ------------------------------------------------------------------------

    def _watermark(self, conn: sqlite3.Connection) -> int:
        row = conn.execute(
            f"SELECT delivered_id FROM {DELIVERY_TABLE} WHERE session_id = ?",  # noqa: S608  # nosec B608 - constant table names
            (self.session_id,),
        ).fetchone()
        return int(row[0]) if row else 0

    def _inline_ids(self, conn: sqlite3.Connection, watermark: int) -> set[int]:
        rows = conn.execute(
            f"SELECT message_id FROM {DELIVERED_INLINE_TABLE} "  # noqa: S608  # nosec B608 - constant table names
            "WHERE session_id = ? AND message_id > ?",
            (self.session_id, watermark),
        ).fetchall()
        return {int(row[0]) for row in rows}

    def _take_pending_sync(self) -> list[Any]:
        with self._locked_connection() as conn:
            watermark = self._watermark(conn)
            inline_ids = self._inline_ids(conn, watermark)
            rows = conn.execute(
                f"SELECT id, message_data FROM {self.messages_table} "  # noqa: S608  # nosec B608 - constant table names
                "WHERE session_id = ? AND id > ? ORDER BY id ASC",
                (self.session_id, watermark),
            ).fetchall()
            pending: list[Any] = []
            for row_id, data in rows:
                if int(row_id) in inline_ids:
                    continue
                try:
                    item = json.loads(data)
                except (TypeError, ValueError):
                    continue
                if isinstance(item, dict) and item.get("role") == "user":
                    pending.append(item)
            if rows:
                last = int(rows[-1][0])
                conn.execute(
                    f"INSERT INTO {DELIVERY_TABLE} (session_id, delivered_id) "  # noqa: S608  # nosec B608 - constant table names
                    "VALUES (?, ?) ON CONFLICT(session_id) DO UPDATE SET "
                    "delivered_id = excluded.delivered_id",
                    (self.session_id, last),
                )
                conn.execute(
                    f"DELETE FROM {DELIVERED_INLINE_TABLE} "  # noqa: S608  # nosec B608 - constant table names
                    "WHERE session_id = ? AND message_id <= ?",
                    (self.session_id, last),
                )
                conn.commit()
        return pending

    async def take_pending(self) -> list[Any]:
        """User items written since the last delivery, oldest first; marks them delivered.

        Engine-written items (assistant text, tool calls and outputs) are never user
        items, so only what Strix added for the model is returned: the seeded task,
        mailbox messages, recovery nudges, a resume instruction.
        """
        return await asyncio.to_thread(self._take_pending_sync)

    async def delivered_watermark(self) -> int:
        def _read() -> int:
            with self._locked_connection() as conn:
                return self._watermark(conn)

        return await asyncio.to_thread(_read)

    def _delivered_items_sync(self, max_id: int | None = None) -> list[Any]:
        with self._locked_connection() as conn:
            watermark = self._watermark(conn) if max_id is None else max_id
            inline_ids = self._inline_ids(conn, watermark) if max_id is None else set()
            rows = conn.execute(
                f"SELECT id, message_data FROM {self.messages_table} "  # noqa: S608  # nosec B608 - constant table names
                "WHERE session_id = ? ORDER BY id ASC",
                (self.session_id,),
            ).fetchall()
        delivered: list[Any] = []
        for row_id, data in rows:
            rid = int(row_id)
            if rid > watermark and rid not in inline_ids:
                continue
            try:
                item = json.loads(data)
            except (TypeError, ValueError):
                continue
            delivered.append(item)
        return delivered

    async def delivered_items(self, *, max_id: int | None = None) -> list[Any]:
        """Items already delivered to the model (up to watermark, plus inline-delivered)."""
        return await asyncio.to_thread(self._delivered_items_sync, max_id)

    async def turn_input(self) -> list[Any]:
        """The conversation so far, for ``ToolContext.turn_input`` (``parent_history``)."""
        return cast("list[Any]", await self.get_items())
