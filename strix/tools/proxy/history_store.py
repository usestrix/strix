"""The recorded traffic of a scan in one SQLite file.

Several proxy processes write to the file while others search it. It holds
requests with their real credentials, so it stays inside the sandbox and only its
owner may read it. Code in the sandbox can still change it: an entry shows what
was recorded, it does not prove what happened.

Only the standard library is used, so the module also works inside the sandbox.
"""

from __future__ import annotations

import base64
import functools
import json
import os
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from fnmatch import translate
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Literal, Self

from strix.tools.proxy.backend import (
    Exchange,
    HistoryPage,
    HistoryRow,
    HistoryScope,
    ProxyError,
    RawRequest,
    RequestInfo,
    ResponseInfo,
)
from strix.tools.proxy.history_filter import compile_filter, register_functions


if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path

    from strix.tools.proxy.caido_api import SortBy, SortOrder


_BUSY_SECONDS = 10.0
_MAX_ROWS = 1000
# The two bodies come last: SQLite then finds the other columns without reading them.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    source TEXT NOT NULL,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    is_tls INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    ext TEXT NOT NULL,
    error TEXT,
    status INTEGER,
    answered_at REAL,
    roundtrip_ms INTEGER,
    response_length INTEGER,
    request_raw BLOB NOT NULL,
    response_raw BLOB
);
CREATE INDEX IF NOT EXISTS exchanges_by_time ON exchanges (created_at, id);
CREATE INDEX IF NOT EXISTS exchanges_by_host ON exchanges (host COLLATE NOCASE, created_at, id);
CREATE TABLE IF NOT EXISTS scopes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    allowlist TEXT NOT NULL,
    denylist TEXT NOT NULL
);
"""
_INFO = (
    "id, host, port, method, path, query, is_tls, created_at, "
    "status, response_length, answered_at, roundtrip_ms"
)
# Never NULL, or requests without an answer would drop out between two pages.
_SORT_KEYS: dict[SortBy, str] = {
    "timestamp": "created_at",
    "host": "host",
    "method": "method",
    "path": "path",
    "source": "source",
    "status_code": "ifnull(status, -1)",
    "response_time": "ifnull(roundtrip_ms, -1)",
    "response_size": "ifnull(response_length, -1)",
}


@dataclass(frozen=True)
class Answer:
    status: int
    raw: bytes
    received_at: float
    roundtrip_ms: int | None = None


@dataclass(frozen=True)
class Recording:
    """A finished exchange. Without ``answer``, ``error`` says why none came.

    A WebSocket message is an entry too, with either ``raw`` or ``answer``.
    """

    created_at: float
    source: Literal["proxy", "replay"]
    host: str
    port: int
    is_tls: bool
    method: str
    path: str
    query: str
    raw: bytes
    answer: Answer | None = None
    error: str | None = None
    protocol: Literal["http1", "http2", "websocket"] = "http1"


class HistoryStore:
    """One connection to the file. Use it in the thread that made it."""

    def __init__(self, path: Path) -> None:
        # SQLite gives its side files the rights of this one.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        path.chmod(0o600)  # for a file that was there already
        self._db = sqlite3.connect(path, timeout=_BUSY_SECONDS, autocommit=True)
        try:
            self._set_up()
            register_functions(self._db)
            self._db.create_function("in_scope", 4, _in_scope, deterministic=True)
        except BaseException:
            self._db.close()
            raise

    def _set_up(self) -> None:
        # SQLite's own waiting does not cover the change to WAL, and the proxy
        # processes all open a new file at the same moment.
        deadline = time.monotonic() + _BUSY_SECONDS
        while True:
            try:
                self._db.execute("PRAGMA journal_mode = WAL")
                # A crash of the computer may cost the last entries, never the file.
                self._db.execute("PRAGMA synchronous = NORMAL")
                self._db.executescript(_SCHEMA)
            except sqlite3.OperationalError as exc:
                busy = exc.sqlite_errorcode & 0xFF in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}
                if not busy or time.monotonic() > deadline:
                    raise
                time.sleep(0.02)
            else:
                return

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def together(self) -> Generator[None]:
        """Store everything recorded inside as one, which is much faster."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException:
            # Left open, it would lock out the other processes. SQLite may have ended it.
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def record(self, entry: Recording) -> str:
        """Store ``entry`` and return its id."""
        answer = entry.answer
        # A time that cannot be shown would break every list with this entry in it.
        _time(entry.created_at)
        if answer:
            _time(answer.received_at)
        with closing(
            self._db.execute(
                "INSERT INTO exchanges (created_at, source, protocol, host, port, is_tls, method, "
                "path, query, ext, error, status, answered_at, roundtrip_ms, response_length, "
                "request_raw, response_raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    entry.created_at,
                    entry.source,
                    entry.protocol,
                    _text(entry.host).strip("[]"),
                    entry.port,
                    entry.is_tls,
                    _text(entry.method),
                    _text(entry.path),
                    _text(entry.query),
                    PurePosixPath(_text(entry.path)).suffix.removeprefix("."),
                    None if entry.error is None else _text(entry.error),
                    answer.status if answer else None,
                    answer.received_at if answer else None,
                    answer.roundtrip_ms if answer else None,
                    len(answer.raw) if answer else None,
                    entry.raw,
                    answer.raw if answer else None,
                ),
            )
        ) as cursor:
            return str(cursor.lastrowid)

    def list_requests(
        self,
        *,
        filter_: str | None = None,
        first: int = 50,
        after: str | None = None,
        sort_by: SortBy = "timestamp",
        sort_order: SortOrder = "desc",
        scope_id: str | None = None,
    ) -> HistoryPage:
        condition = compile_filter(filter_ or "")
        where, values = [condition.sql], list(condition.values)
        if scope_id:
            scope = self.get_scope(scope_id)
            if scope is None:
                raise ProxyError(f"There is no scope {scope_id}")
            where.append("in_scope(host, path, ?, ?)")
            values += [json.dumps(scope.allowlist), json.dumps(scope.denylist)]
        key = _SORT_KEYS[sort_by]
        direction, beyond = ("DESC", "<") if sort_order == "desc" else ("ASC", ">")
        if after:
            where.append(f"({key}, id) {beyond} (?, ?)")
            values += _read_cursor(after, sort_by)
        count = max(1, min(first, _MAX_ROWS))
        found = self._db.execute(
            f"SELECT {key}, {_INFO} FROM exchanges WHERE {' AND '.join(where)} "  # noqa: S608  # nosec B608
            f"ORDER BY {key} {direction}, id {direction} LIMIT ?",
            [*values, count + 1],
        ).fetchall()
        rows = [
            HistoryRow(_cursor(sort_by, key_value, info[0]), _request(info), _response(info))
            for key_value, *info in found[:count]
        ]
        return HistoryPage(
            rows=rows,
            has_next=len(found) > count,
            has_previous=bool(after),
            start_cursor=rows[0].cursor if rows else None,
            end_cursor=rows[-1].cursor if rows else None,
        )

    def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        condition = compile_filter(filter_)
        found = self._db.execute(
            "SELECT id, host, port, is_tls, request_raw FROM exchanges "  # noqa: S608  # nosec B608
            f"WHERE {condition.sql} ORDER BY created_at DESC, id DESC LIMIT ?",
            [*condition.values, max(1, min(first, _MAX_ROWS))],
        )
        return [
            RawRequest(str(number), host, port, bool(is_tls), raw)
            for number, host, port, is_tls, raw in found
        ]

    def get_exchange(self, request_id: str) -> Exchange | None:
        number = _number(request_id)
        found = self._db.execute(
            f"SELECT {_INFO}, request_raw, response_raw FROM exchanges WHERE id = ?",  # noqa: S608  # nosec B608
            (number,),
        ).fetchone()
        if found is None:
            return None
        *info, request_raw, response_raw = found
        return Exchange(_request(info), request_raw, response_raw)

    def existing_ids(self, request_ids: list[str]) -> set[str]:
        return {
            request_id
            for request_id in request_ids
            if self._db.execute(
                "SELECT 1 FROM exchanges WHERE id = ?", (_number(request_id),)
            ).fetchone()
        }

    # --- scopes ---

    def list_scopes(self) -> list[HistoryScope]:
        found = self._db.execute("SELECT id, name, allowlist, denylist FROM scopes ORDER BY id")
        return [_scope(row) for row in found]

    def get_scope(self, scope_id: str) -> HistoryScope | None:
        found = self._db.execute(
            "SELECT id, name, allowlist, denylist FROM scopes WHERE id = ?", (_number(scope_id),)
        ).fetchone()
        return None if found is None else _scope(found)

    def create_scope(
        self, name: str, *, allowlist: list[str] | None = None, denylist: list[str] | None = None
    ) -> HistoryScope:
        found = self._db.execute(
            "INSERT INTO scopes (name, allowlist, denylist) VALUES (?, ?, ?) "
            "RETURNING id, name, allowlist, denylist",
            (_text(name), json.dumps(allowlist or []), json.dumps(denylist or [])),
        ).fetchall()
        return _scope(found[0])

    def update_scope(
        self,
        scope_id: str,
        name: str,
        *,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
    ) -> HistoryScope:
        found = self._db.execute(
            "UPDATE scopes SET name = ?, allowlist = ?, denylist = ? WHERE id = ? "
            "RETURNING id, name, allowlist, denylist",
            (
                _text(name),
                json.dumps(allowlist or []),
                json.dumps(denylist or []),
                _number(scope_id),
            ),
        ).fetchall()
        if not found:
            raise ProxyError(f"There is no scope {scope_id}")
        return _scope(found[0])

    def delete_scope(self, scope_id: str) -> None:
        gone = self._db.execute("DELETE FROM scopes WHERE id = ?", (_number(scope_id),))
        if not gone.rowcount:
            raise ProxyError(f"There is no scope {scope_id}")


def _text(value: str) -> str:
    """SQLite refuses text with single surrogates, which odd bytes in a request can become."""
    return value.encode(errors="replace").decode()


def _number(text: str) -> int:
    """An id as SQLite stores it; no entry has the id -1."""
    return int(text) if re.fullmatch(r"[0-9]{1,18}", text) else -1


def _request(info: list[object] | tuple[object, ...]) -> RequestInfo:
    number, host, port, method, path, query, is_tls, created_at, *_ = info
    return RequestInfo(
        id=str(number),
        host=str(host),
        port=int(str(port)),
        method=str(method),
        path=str(path),
        query=str(query),
        is_tls=bool(is_tls),
        created_at=_time(created_at),
    )


def _response(info: list[object] | tuple[object, ...]) -> ResponseInfo | None:
    status, length, answered_at, roundtrip_ms = info[8:12]
    if status is None:
        return None
    return ResponseInfo(
        id=str(info[0]),
        status_code=int(str(status)),
        length=int(str(length)),
        created_at=_time(answered_at),
        roundtrip_ms=None if roundtrip_ms is None else int(str(roundtrip_ms)),
    )


def _time(seconds: object) -> datetime:
    return datetime.fromtimestamp(float(str(seconds)), UTC)


def _scope(row: tuple[int, str, str, str]) -> HistoryScope:
    number, name, allowlist, denylist = row
    return HistoryScope(
        str(number), name, json.loads(allowlist), json.loads(denylist), indexed=True
    )


def _cursor(sort_by: SortBy, key: object, number: object) -> str:
    return base64.urlsafe_b64encode(json.dumps([sort_by, key, number]).encode()).decode()


def _read_cursor(cursor: str, sort_by: SortBy) -> list[str | int | float]:
    try:
        made_for, key, number = json.loads(base64.urlsafe_b64decode(cursor))
        str(key).encode()
    except (ValueError, TypeError, RecursionError) as exc:
        raise ProxyError("This cursor is not one from an earlier page") from exc
    if made_for != sort_by or not isinstance(key, str | int | float) or type(number) is not int:
        raise ProxyError("This cursor belongs to a list in another order")
    if any(isinstance(part, int) and abs(part) >= 2**63 for part in (key, number)):
        raise ProxyError("This cursor is not one from an earlier page")
    return [key, number]


# --- scope patterns ---


_IPV6 = re.compile(r"^\[([0-9a-f.*]*:[0-9a-f:.*]*)\](?=/|$)")


@functools.lru_cache(maxsize=64)
def _patterns(patterns: str) -> list[tuple[bool, re.Pattern[str]]]:
    """Each pattern, and whether it describes an address with its path."""
    # The brackets around an IPv6 address are no choice of characters.
    lowered = [_IPV6.sub(r"\1", pattern.lower()) for pattern in json.loads(patterns)]
    return [("/" in pattern, re.compile(translate(pattern))) for pattern in lowered]


def _in_scope(host: str, path: str, allowlist: str, denylist: str) -> bool:
    """A pattern with a slash is compared with host and path, any other with the host.

    The denylist also compares the file name, so that ``*.gif`` hides images.
    """
    host, path = host.lower(), path.lower()
    address, file_name = host + path, path.rpartition("/")[2]
    for with_path, pattern in _patterns(denylist):
        if pattern.match(address if with_path else host):
            return False
        if not with_path and pattern.match(file_name):
            return False
    allowed = _patterns(allowlist)
    return not allowed or any(
        pattern.match(address if with_path else host) for with_path, pattern in allowed
    )
