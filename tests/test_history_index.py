"""The search index: it makes searches fast and must never change what they find."""

from __future__ import annotations

import random
import sqlite3
import stat
import sys
from contextlib import closing
from dataclasses import replace
from typing import TYPE_CHECKING, Any

import pytest

from strix.tools.proxy.history_filter import compile_filter
from strix.tools.proxy.history_index import HistoryIndex, containing, index_file
from strix.tools.proxy.history_store import Answer, HistoryStore, Recording


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


HOSTS = ("shop.test", "SHOP.test", "api.test", "[::1]", "xn--mnchen-3ya.test")
PATHS = ("/", "/api/Orders", "/api/orders/7", "/über/ÄPFEL", "/a%20b", '/say"hi"', "/k\u212a")
BODIES = (
    b'{"Token":"abcDEF","id":7}',
    b"plain text with the word needle",
    b"NEEDLE in capitals",
    "Übergrößen und ÄPFEL".encode(),
    b"\xff\xfe needle after bytes that are no text",
    b"binary\0needle",
    b"",
    b"ab",
    "300 \u212aelvin".encode(),
    b'quote " and (brackets) AND OR NOT *',
)
FILTERS = (
    "needle",
    "NEEDLE",
    '"the word needle"',
    '"nothing like this"',
    "ab",
    "a",
    '"quote \\" and"',
    '"AND OR NOT"',
    '"(brackets)"',
    "übergrößen",
    "ÄPFEL",
    "300 \u212ael",
    "\u212aelvin",
    "kelvin",
    "path:orders",
    "path:ORDERS",
    "path=/api/orders/7",
    "path!=/api/orders/7",
    "path:äpfel",
    "path:kk",
    'path:"/k"',
    "host:SHOP",
    "host=shop.test",
    "host=SHOP.TEST needle",
    "query:N=1",
    "request:Cookie",
    "response:needle status=404",
    "-needle",
    "-(needle OR path:orders)",
    "NOT response:token",
    "needle OR token",
    "needle OR ab",
    "needle OR status=404",
    "(needle OR token) path:api",
    "needle -path:api",
    "needle path~^/api",
    "source=replay needle",
)


def _entries(count: int, seed: int = 1) -> list[Recording]:
    chosen = random.Random(seed)  # noqa: S311
    found = []
    for n in range(count):
        path = chosen.choice(PATHS)
        body = chosen.choice(BODIES)
        if n % 50 == 49:
            body = b"x" * (2 << 20) + b"needle"
        status = chosen.choice((200, 404, None))
        found.append(
            Recording(
                created_at=1767225600.0 + chosen.randrange(100),
                source=chosen.choice(("proxy", "replay")),
                host=chosen.choice(HOSTS),
                port=chosen.choice((80, 443)),
                is_tls=False,
                method=chosen.choice(("GET", "POST")),
                path=path,
                query=f"n={n}",
                raw=f"GET {path}?n={n} HTTP/1.1\r\nCookie: s={n}\r\n\r\n".encode() + body,
                answer=None if status is None else Answer(status, b"HTTP/1.1\r\n\r\n" + body, 1.0),
                protocol=chosen.choice(("http1", "http2", "websocket")),
            )
        )
    return found


@pytest.fixture
def stores(tmp_path: Path) -> Iterator[tuple[HistoryStore, HistoryStore]]:
    """The same traffic twice: the first has an index beside it."""
    (tmp_path / "plain").mkdir()
    with (
        HistoryStore(tmp_path / "history.db") as indexed,
        HistoryStore(tmp_path / "plain" / "history.db") as plain,
    ):
        yield indexed, plain


def _record(stores: tuple[HistoryStore, HistoryStore], entries: list[Recording]) -> None:
    for entry in entries:
        for store in stores:
            store.record(entry)


def _index(store: HistoryStore) -> None:
    with closing(HistoryIndex(store._db, store._index_file)) as index:
        while index.add_new():
            pass


def _pages(store: HistoryStore, **arguments: Any) -> list[Any]:
    """Every page of a list, so that paging is compared too."""
    pages, after = [], None
    while True:
        page = store.list_requests(first=40, after=after, **arguments)
        pages.append(page)
        if not page.has_next:
            return pages
        after = page.end_cursor


@pytest.mark.parametrize("newer", [0, 60], ids=["current", "behind"])
def test_the_index_changes_no_result(
    stores: tuple[HistoryStore, HistoryStore], newer: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Else a slow computer would leave out a total on one side only.
    monkeypatch.setattr("strix.tools.proxy.history_store._COUNT_SECONDS", 60)
    indexed, plain = stores
    _record(stores, _entries(200))
    _index(indexed)
    _record(stores, _entries(newer, seed=2))

    for text in FILTERS:
        for order in ({}, {"sort_order": "asc"}, {"sort_by": "response_size"}):
            assert _pages(indexed, filter_=text, **order) == _pages(plain, filter_=text, **order), (
                text,
                order,
            )
        assert indexed.list_raw_requests(text, first=30) == plain.list_raw_requests(text, first=30)
    scope = {"allowlist": ["shop.test"], "denylist": ["*/api/*"]}
    assert indexed.create_scope("s", **scope) == plain.create_scope("s", **scope)
    for place in (
        {},
        {"scope_id": "1"},
        {"parent_id": "http://shop.test:443/"},
        {"parent_id": "http://SHOP.test:80/api/", "depth": "ALL"},
    ):
        assert indexed.sitemap(**place) == plain.sitemap(**place), place
    entry = "http://shop.test:80/api/"
    assert indexed.sitemap_entry(entry) == plain.sitemap_entry(entry)


def test_only_what_can_match_is_read(stores: tuple[HistoryStore, HistoryStore]) -> None:
    indexed, _ = stores
    entry = _entries(1)[0]
    for n in range(400):
        indexed.record(replace(entry, path=f"/p{n}", raw=b"GET /", answer=None))
    _index(indexed)
    read: list[object] = []

    def counted(value: object, wanted: object) -> bool:
        read.append(value)
        return str(wanted) in str(value)

    indexed._db.create_function("has_text", 2, counted)
    assert indexed.list_requests(filter_="path:/p399").total == 1
    assert len(read) < 10
    read.clear()
    assert indexed.list_requests(filter_='"never sent"').total == 0
    assert read == []


def test_an_index_that_is_not_ready_or_broken_is_not_used(
    stores: tuple[HistoryStore, HistoryStore],
) -> None:
    indexed, _ = stores
    _record(stores, _entries(5))
    everything = indexed.list_requests(filter_="path:/").total
    indexed._index_file.touch()  # the indexer has begun, its tables are not there yet
    assert indexed.list_requests(filter_="path:/").total == everything
    indexed._index_file.write_bytes(b"no database" * 1000)
    assert indexed.list_requests(filter_="path:/").total == everything
    assert indexed.sitemap()["success"]


def test_an_index_that_breaks_later_is_not_used(
    stores: tuple[HistoryStore, HistoryStore],
) -> None:
    indexed, plain = stores
    _record(stores, _entries(200))
    _index(indexed)
    assert indexed._has_index()
    with closing(sqlite3.connect(indexed._index_file, autocommit=True)) as raw:
        raw.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        size = raw.execute("PRAGMA page_size").fetchone()[0]
        parts = "('words_data', 'words_idx', 'endpoints')"
        roots = raw.execute(f"SELECT rootpage FROM sqlite_schema WHERE name IN {parts}").fetchall()  # noqa: S608
    with indexed._index_file.open("r+b") as file:
        for (page,) in roots:
            file.seek((page - 1) * size)
            file.write(b"\xff" * size)
    with HistoryStore(indexed._index_file.with_name("history.db")) as later:
        assert later._has_index()  # it still looks sound
        for text in ("needle", '"never sent"', "path:orders"):
            assert later.list_requests(filter_=text) == plain.list_requests(filter_=text)
            assert later.list_raw_requests(text, first=9) == plain.list_raw_requests(text, first=9)
        assert later.sitemap() == plain.sitemap()


def test_a_history_that_lost_entries_gets_a_new_index(
    stores: tuple[HistoryStore, HistoryStore],
) -> None:
    """As after a crash of the computer: the numbers of lost entries are given again."""
    indexed, plain = stores
    _record(stores, _entries(20))
    _index(indexed)
    for store in stores:
        store._db.execute("DELETE FROM exchanges WHERE id > 10")
        store._db.execute("UPDATE sqlite_sequence SET seq = 10 WHERE name = 'exchanges'")
    others = [replace(entry, path="/other", created_at=5.0) for entry in _entries(15, seed=3)]
    _record(stores, others)
    for _ in range(2):
        for text in ("path:/other", "needle", "path:orders"):
            assert indexed.list_requests(filter_=text) == plain.list_requests(filter_=text)
        assert indexed.sitemap() == plain.sitemap()
        _index(indexed)
    assert indexed._has_index()


def test_the_index_continues_where_it_stopped(stores: tuple[HistoryStore, HistoryStore]) -> None:
    indexed, _ = stores
    for part in range(3):
        _record(stores, _entries(20, seed=part))
        _index(indexed)
    with closing(sqlite3.connect(indexed._index_file)) as raw:
        assert raw.execute("SELECT indexed FROM state").fetchall() == [(60,)]
        hits = raw.execute("SELECT sum(hits) FROM endpoints").fetchone()[0]
    http = "-protocol=websocket"
    assert hits == indexed.list_requests(filter_=http).total


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such rights")
def test_the_index_is_as_private_as_the_history(
    stores: tuple[HistoryStore, HistoryStore], tmp_path: Path
) -> None:
    indexed, _ = stores
    _record(stores, _entries(5))
    with closing(HistoryIndex(indexed._db, indexed._index_file)) as index:
        index.add_new()
        files = list(tmp_path.glob("history-index.db*"))
        assert len(files) == 3
        assert {stat.S_IMODE(file.stat().st_mode) for file in files} == {0o600}


def test_filling_the_index_does_not_hold_up_the_recording(
    stores: tuple[HistoryStore, HistoryStore], tmp_path: Path
) -> None:
    indexed, _ = stores
    _record(stores, _entries(5))
    with closing(HistoryIndex(indexed._db, index_file(tmp_path / "history.db"))) as index:
        index._db.execute("BEGIN IMMEDIATE")
        index._add_batch()
        with closing(sqlite3.connect(tmp_path / "history.db", timeout=0)) as other:
            other.execute("DELETE FROM scopes")  # takes the lock for writing
        index._db.execute("ROLLBACK")


@pytest.mark.parametrize(
    ("value", "question"),
    [
        ("Abc", '("abc")'),
        ("abcd", '("abc" AND "bcd")'),
        ("aaaaa", '("aaa")'),
        ('a"b', '("a""b")'),
        ("ab", ""),
        ("", ""),
        ("äpfel", ""),
        ("s\u212a", ""),  # its small letter is an ASCII k
        ("abc\0", ""),
    ],
)
def test_the_question_to_the_index(value: str, question: str) -> None:
    assert containing(value) == question


def test_a_long_text_asks_a_short_question() -> None:
    long = "".join(map(str, range(1000)))
    assert containing(long).count('"') <= 32


@pytest.mark.parametrize(
    ("text", "question"),
    [
        ("abc status=200", '(("abc"))'),
        ("abc path:def", '(("abc") AND ("def"))'),
        ("abc OR def", '(("abc") OR ("def"))'),
        ("abc OR status=200", ""),
        ("-abc", ""),
        ("path!=/abc", ""),
        ("method:POST", ""),
        ("path~abc", ""),
        ("host=abc", ""),
    ],
)
def test_what_a_filter_asks_the_index(text: str, question: str) -> None:
    assert compile_filter(text).words == question
