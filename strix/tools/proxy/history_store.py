"""The recorded traffic of a scan in one SQLite file.

The proxy (containers/proxy) writes to the file while others search it. It holds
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
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from fnmatch import translate
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Concatenate, Literal, Self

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
from strix.tools.proxy.history_filter import Condition, compile_filter, register_functions
from strix.tools.proxy.history_index import containing, index_file, keep_indexed
from strix.tools.proxy.sitemap import RAW_LIMIT, Place, entry_details, entry_page


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.tools.proxy.backend import SitemapDepth, SortBy, SortOrder
    from strix.tools.proxy.history_filter import SqlValue


_BUSY_SECONDS = 10.0
_MAX_ROWS = 1000
_COUNT_SECONDS = 0.5
_FEW = 2000  # entries, which are faster to read and sort than to look for by time
_INDEXED = "(SELECT indexed FROM search.state)"
# The two bodies come last: SQLite then finds the other columns without reading them.
# The indexes hold what lists are filtered and sorted by, so that needs no entry itself.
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
CREATE INDEX IF NOT EXISTS exchanges_by_time ON exchanges (
    created_at, id, status, method, response_length, roundtrip_ms, source, protocol
);
CREATE INDEX IF NOT EXISTS exchanges_by_host ON exchanges (
    host COLLATE NOCASE, created_at, id, status, method, response_length, roundtrip_ms,
    source, protocol
);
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
# A page may make a browser ask for addresses of a megabyte, a thousand to a list.
_SHORT_INFO = _INFO.replace(
    "path, query",
    ", ".join(
        f"iif(length({name}) > 4000, substr({name}, 1, 4000) || ' (cut)', {name})"
        for name in ("path", "query")
    ),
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


def _also_without_index[**P, R](
    search: Callable[Concatenate[HistoryStore, P], R],
) -> Callable[Concatenate[HistoryStore, P], R]:
    """Search again without the index when that turns out to be damaged."""

    def searching(self: HistoryStore, /, *args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return search(self, *args, **kwargs)
        except sqlite3.DatabaseError as exc:
            damaged = {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}
            if self._broken or not self._attached or exc.sqlite_errorcode & 0xFF not in damaged:
                raise
            self._broken = True
            return search(self, *args, **kwargs)

    return searching


class HistoryStore:
    """One connection to the file. Use it in the thread that made it."""

    def __init__(self, path: Path) -> None:
        # SQLite gives its side files the rights of this one.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        path.chmod(0o600)  # for a file that was there already
        self._index_file = index_file(path)
        self._attached = self._broken = False
        self._db = sqlite3.connect(path, timeout=_BUSY_SECONDS, autocommit=True)
        try:
            self._set_up()
            register_functions(self._db)
            self._db.create_function("in_scope", 4, _in_scope, deterministic=True)
        except BaseException:
            self._db.close()
            raise

    def _set_up(self) -> None:
        # SQLite's own waiting does not cover the change to WAL, and several
        # processes can open a new file at the same moment.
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

    @_also_without_index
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
        where, values, few = self._narrowed(condition)
        if scope_id:
            in_scope, lists = self._scope_condition(scope_id)
            where.append(in_scope)
            values += lists
        found_by, matching = " AND ".join(where), list(values)
        key = _SORT_KEYS[sort_by]
        if few and sort_by == "timestamp":
            key = "+created_at"  # the plus keeps SQLite from going through all by time
        direction, beyond = ("DESC", "<") if sort_order == "desc" else ("ASC", ">")
        if after:
            where.append(f"({key}, id) {beyond} (?, ?)")
            values += _read_cursor(after, sort_by)
        count = max(1, min(first, _MAX_ROWS))
        found = self._db.execute(
            f"SELECT {key}, {_SHORT_INFO} FROM exchanges WHERE id IN ("  # noqa: S608  # nosec B608
            f"SELECT id FROM exchanges WHERE {' AND '.join(where)} "
            f"ORDER BY {key} {direction}, id {direction} LIMIT ?) "
            f"ORDER BY {key} {direction}, id {direction}",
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
            total=self._count(found_by, matching) if len(found) > count or after else len(found),
        )

    # --- the index ---

    def keep_indexed(self) -> None:
        """Index what is recorded, until the process ends."""
        keep_indexed(self._db, self._index_file)

    def _has_index(self) -> bool:
        if self._broken:
            return False
        try:
            if not self._attached and self._index_file.exists():
                self._db.execute("ATTACH ? AS search", (str(self._index_file),))
                self._attached = True
            # An index that is ahead of the history belongs to entries that are gone.
            return self._attached and bool(
                self._db.execute(
                    "SELECT 1 FROM search.state AS s WHERE indexed = 0 OR EXISTS ("
                    "SELECT 1 FROM exchanges WHERE id = indexed AND created_at = s.created_at)"
                ).fetchone()
            )
        except sqlite3.DatabaseError:  # not set up yet, or broken
            return False

    def _narrowed(self, condition: Condition) -> tuple[list[str], list[SqlValue], bool]:
        """The condition, what the index adds to it, and whether few entries are left."""
        where, values = [condition.sql], list(condition.values)
        if not condition.words or not self._has_index():
            return where, values, False
        hits, others, indexed = self._db.execute(
            "SELECT (SELECT count(*) FROM search.words WHERE words MATCH ?), "  # noqa: S608  # nosec B608
            "(SELECT count(*) FROM search.unsearchable) + "
            f"(SELECT ifnull(max(id), 0) FROM exchanges) - {_INDEXED}, {_INDEXED}",
            (condition.words,),
        ).fetchone()
        if hits > indexed / 4:
            return where, values, False
        where.insert(
            0,
            f"(id > {_INDEXED} OR id IN (SELECT id FROM search.unsearchable) "  # noqa: S608  # nosec B608
            "OR id IN (SELECT rowid FROM search.words WHERE words MATCH ?))",
        )
        return where, [condition.words, *values], hits + others <= _FEW

    def _count(self, where: str, values: list[SqlValue]) -> int | None:
        """How many entries match, or None when counting them takes too long."""
        limit = time.monotonic() + _COUNT_SECONDS
        self._db.set_progress_handler(lambda: time.monotonic() > limit, 1000)
        try:
            query = f"SELECT count(*) FROM exchanges WHERE {where}"  # noqa: S608  # nosec B608
            return int(self._db.execute(query, values).fetchone()[0])
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode != sqlite3.SQLITE_INTERRUPT:
                raise
            return None
        finally:
            self._db.set_progress_handler(None, 0)

    @_also_without_index
    def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        where, values, few = self._narrowed(compile_filter(filter_))
        found = self._db.execute(
            f"SELECT id, host, port, is_tls, substr(request_raw, 1, {RAW_LIMIT}) FROM exchanges "  # noqa: S608  # nosec B608
            f"WHERE {' AND '.join(where)} ORDER BY {'+' * few}created_at DESC, id DESC LIMIT ?",
            [*values, max(1, min(first, _MAX_ROWS))],
        )
        return [
            RawRequest(str(number), host, port, bool(is_tls), raw)
            for number, host, port, is_tls, raw in found
        ]

    def get_exchange(self, request_id: str) -> Exchange | None:
        number = _number(request_id)
        found = self._db.execute(
            f"SELECT {_INFO}, request_raw, response_raw, error FROM exchanges WHERE id = ?",  # noqa: S608  # nosec B608
            (number,),
        ).fetchone()
        if found is None:
            return None
        *info, request_raw, response_raw, note = found
        return Exchange(_request(info), request_raw, response_raw, note)

    def existing_ids(self, request_ids: list[str]) -> set[str]:
        return {
            request_id
            for request_id in request_ids
            if self._db.execute(
                "SELECT 1 FROM exchanges WHERE id = ?", (_number(request_id),)
            ).fetchone()
        }

    # --- sitemap ---

    @_also_without_index
    def sitemap(
        self,
        *,
        scope_id: str | None = None,
        parent_id: str | None = None,
        depth: SitemapDepth = "DIRECT",
        page: int = 1,
    ) -> dict[str, Any]:
        place = Place.parse(parent_id) if parent_id else None
        return entry_page(
            self._endpoints(place, scope_id), place, everything=depth == "ALL", page=page
        )

    @_also_without_index
    def sitemap_entry(self, entry_id: str) -> dict[str, Any]:
        place = Place.parse(entry_id)
        where, values = place.condition()
        condition = Condition(where, tuple(values), containing(place.path))
        narrowed, more, few = self._narrowed(condition)
        if few:  # else going back from the newest finds enough of them soon
            where, values = " AND ".join(narrowed), more
        newest = self._db.execute(
            "SELECT id, method, path, query, status, response_length, "  # noqa: S608  # nosec B608
            f"substr(request_raw, 1, {RAW_LIMIT}) FROM exchanges WHERE id IN (SELECT id "
            f"FROM exchanges WHERE protocol != 'websocket' AND {where} "
            f"ORDER BY {'+' * few}created_at DESC, id DESC LIMIT 200) "
            "ORDER BY created_at DESC, id DESC",
            values,
        ).fetchall()
        if not newest:
            raise ProxyError(f"There is no sitemap entry {entry_id}")
        return entry_details(place, self._endpoints(place, None), newest)

    def _endpoints(self, place: Place | None, scope_id: str | None) -> list[Any]:
        where, values = place.condition() if place else ("1", [])
        if scope_id:
            condition, more = self._scope_condition(scope_id)
            where, values = f"{where} AND {condition}", [*values, *more]
        source = (
            "SELECT host, port, is_tls, method, path, status, 1 AS hits, id AS newest "
            "FROM exchanges WHERE protocol != 'websocket' AND method != ''"
        )
        if self._has_index():
            indexed = (
                "SELECT host, port, is_tls, method, path, nullif(status, -1) AS status, hits, "
                "newest FROM search.endpoints"
            )
            newer = f"{source} AND id > {_INDEXED}"
            # Alone, the endpoints of the index come in the right order already.
            any_newer = self._db.execute(f"{newer} LIMIT 1").fetchone()
            source = f"{indexed} UNION ALL {newer}" if any_newer else indexed
        return self._db.execute(
            "SELECT host, port, is_tls, method, path, sum(hits), max(newest), "  # noqa: S608  # nosec B608
            f"group_concat(DISTINCT status) FROM ({source}) WHERE {where} "
            "GROUP BY host COLLATE NOCASE, port, path, method, is_tls "
            "ORDER BY host COLLATE NOCASE, port, path, method, is_tls",
            values,
        ).fetchall()

    # --- scopes ---

    def _scope_condition(self, scope_id: str) -> tuple[str, list[SqlValue]]:
        scope = self.get_scope(scope_id)
        if scope is None:
            raise ProxyError(f"There is no scope {scope_id}")
        lists = [json.dumps(scope.allowlist), json.dumps(scope.denylist)]
        return "in_scope(host, path, ?, ?)", [*lists]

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
    return HistoryScope(str(number), name, json.loads(allowlist), json.loads(denylist))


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
