"""The file that holds the recorded traffic of a scan."""

from __future__ import annotations

import base64
import json
import stat
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, get_args

import pytest

from strix.tools.proxy import history_store
from strix.tools.proxy.backend import ProxyError, SortBy
from strix.tools.proxy.history_store import _SCHEMA, Answer, HistoryStore, Recording


if TYPE_CHECKING:
    from collections.abc import Iterator


def _entry(host: str = "shop.test", path: str = "/", status: int | None = 200) -> Recording:
    return Recording(
        created_at=1767225600.5,
        source="proxy",
        host=host,
        port=443,
        is_tls=True,
        method="GET",
        path=path,
        query="a=1",
        raw=b"GET \x00\xff",
        answer=None if status is None else Answer(status, b"HTTP/1.1 200 OK\r\n\r\n", 1767225601),
        error="refused" if status is None else None,
    )


@pytest.fixture
def store(tmp_path: Path) -> Iterator[HistoryStore]:
    with HistoryStore(tmp_path / "history.db") as made:
        yield made


def test_an_exchange_comes_back_as_it_was(store: HistoryStore) -> None:
    number = store.record(_entry())

    found = store.get_exchange(number)
    assert found is not None
    assert (found.request_raw, found.response_raw) == (b"GET \x00\xff", b"HTTP/1.1 200 OK\r\n\r\n")
    assert (found.request.host, found.request.port, found.request.is_tls) == (
        "shop.test",
        443,
        True,
    )
    assert found.request.created_at == datetime(2026, 1, 1, 0, 0, 0, 500000, tzinfo=UTC)
    [row] = store.list_requests().rows
    assert row.response is not None
    assert (row.response.status_code, row.response.length) == (200, 19)
    assert row.response.roundtrip_ms is None
    [raw] = store.list_raw_requests("host=shop.test", first=5)
    assert (raw.id, raw.raw) == (number, b"GET \x00\xff")


def test_a_request_without_an_answer_is_kept(store: HistoryStore) -> None:
    number = store.record(_entry(status=None))

    [row] = store.list_requests().rows
    assert (row.request.id, row.response) == (number, None)
    found = store.get_exchange(number)
    assert found is not None
    assert found.response_raw is None


def test_odd_bytes_in_an_address_do_not_stop_the_recording(store: HistoryStore) -> None:
    store.record(_entry(path="/\udcff.php"))

    [row] = store.list_requests(filter_="ext=php").rows
    assert row.request.path == "/?.php"


def test_only_known_ids_exist(store: HistoryStore) -> None:
    number = store.record(_entry())

    asked = [number, "99", "-1", "", "1 OR 1=1", "9" * 40, "\u0661"]
    assert store.existing_ids(asked) == {number}
    assert store.get_exchange("9" * 40) is None


@pytest.mark.parametrize("sort_by", get_args(SortBy))
@pytest.mark.parametrize("sort_order", ["asc", "desc"])
def test_paging_shows_every_entry_once(
    store: HistoryStore, sort_by: SortBy, sort_order: str
) -> None:
    # Everything repeats, and some have no answer: only the id tells entries apart.
    for number in range(23):
        store.record(_entry(path=f"/{number % 3}", status=[200, None, 404][number % 3]))

    seen: list[str] = []
    after = None
    while True:
        page = store.list_requests(
            first=5,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,  # type: ignore[arg-type]
        )
        assert page.has_previous == bool(seen)
        seen += [row.request.id for row in page.rows]
        after = page.end_cursor
        if not page.has_next:
            break

    assert len(seen) == 23
    assert set(seen) == {str(number) for number in range(1, 24)}


def test_a_page_cannot_be_empty_or_endless(store: HistoryStore) -> None:
    for _ in range(3):
        store.record(_entry())

    assert len(store.list_requests(first=0).rows) == 1
    assert len(store.list_requests(first=10**9).rows) == 3


@pytest.mark.parametrize("cursor", ["x", "NQ==", "W10=", "bnVsbA==", "\u00e9", "W10" * 9])
def test_a_made_up_cursor_is_refused(store: HistoryStore, cursor: str) -> None:
    with pytest.raises(ProxyError, match="cursor"):
        store.list_requests(after=cursor)


@pytest.mark.parametrize("key", [10**30, "\ud800", None, [[]]])
@pytest.mark.parametrize("number", [1, 10**30, "1"])
def test_a_cursor_with_impossible_values_is_refused(
    store: HistoryStore, key: object, number: object
) -> None:
    cursor = base64.urlsafe_b64encode(json.dumps(["timestamp", key, number]).encode()).decode()

    with pytest.raises(ProxyError, match="cursor"):
        store.list_requests(after=cursor)


def test_a_time_that_cannot_be_shown_is_not_recorded(store: HistoryStore) -> None:
    with pytest.raises((OverflowError, ValueError)):
        store.record(replace(_entry(), created_at=1e20))

    assert store.list_requests().rows == []


@pytest.mark.parametrize("pattern", ["[::1]", "::1", "[::*]", "[::1]/a*"])
def test_a_scope_knows_ipv6_addresses(store: HistoryStore, pattern: str) -> None:
    store.record(_entry("[::1]", "/a"))
    store.record(_entry("::1", "/a"))
    store.record(_entry("1", "/a"))
    allowed = store.create_scope("a \ud800", allowlist=[pattern])
    denied = store.create_scope("b", denylist=[pattern])

    assert [row.request.id for row in store.list_requests(scope_id=allowed.id).rows] == ["2", "1"]
    assert [row.request.id for row in store.list_requests(scope_id=denied.id).rows] == ["3"]


def test_a_cursor_only_fits_its_order(store: HistoryStore) -> None:
    store.record(_entry())
    cursor = store.list_requests(sort_by="host").end_cursor

    with pytest.raises(ProxyError, match="another order"):
        store.list_requests(after=cursor, sort_by="path")


def test_a_scope_narrows_the_list(store: HistoryStore) -> None:
    for host, path in (
        ("shop.test", "/"),
        ("api.shop.test", "/v1/a"),
        ("api.shop.test", "/v2/a"),
        ("api.shop.test", "/v1/logo.GIF"),
        ("evil.test", "/api.shop.test/x"),
    ):
        store.record(_entry(host, path))

    def ids(allow: list[str], deny: list[str]) -> str:
        scope = store.create_scope("s", allowlist=allow, denylist=deny)
        page = store.list_requests(scope_id=scope.id, sort_order="asc")
        return "".join(row.request.id for row in page.rows)

    assert ids([], []) == "12345"
    assert ids(["*.shop.test"], []) == "234"
    assert ids(["*.SHOP.test"], ["*.gif"]) == "23"
    assert ids(["api.shop.test/v1/*"], []) == "24"
    assert ids([], ["*.shop.test", "shop.test"]) == "5"
    assert ids(["*.test"], ["*/v1/*"]) == "135"


def test_scopes_can_be_changed_and_removed(store: HistoryStore) -> None:
    made = store.create_scope("first", allowlist=["a.test"])
    assert store.list_scopes() == [made]
    changed = store.update_scope(made.id, "second", denylist=["b.test"])
    assert store.get_scope(made.id) == changed
    assert (changed.name, changed.allowlist, changed.denylist) == ("second", [], ["b.test"])
    store.delete_scope(made.id)
    assert store.get_scope(made.id) is None

    for call in (
        lambda: store.update_scope(made.id, "third"),
        lambda: store.delete_scope(made.id),
        lambda: store.list_requests(scope_id=made.id),
    ):
        with pytest.raises(ProxyError, match="no scope"):
            call()


@pytest.mark.skipif(sys.platform == "win32", reason="file rights of POSIX")
def test_only_the_owner_can_read_the_traffic(tmp_path: Path) -> None:
    (tmp_path / "history.db").touch(0o644)
    with HistoryStore(tmp_path / "history.db") as store:
        store.record(_entry())
        files = list(tmp_path.iterdir())
        assert len(files) > 1
        assert {stat.S_IMODE(path.stat().st_mode) for path in files} == {0o600}


def test_a_new_file_can_be_opened_at_the_same_moment(tmp_path: Path) -> None:
    together = threading.Barrier(6)

    def open_and_write(path: Path) -> None:
        together.wait()
        with HistoryStore(path) as store:
            store.record(_entry())

    with ThreadPoolExecutor(6) as pool:
        for attempt in range(25):
            path = tmp_path / f"{attempt}.db"
            for opened in [pool.submit(open_and_write, path) for _ in range(6)]:
                opened.result()
            with HistoryStore(path) as store:
                assert len(store.list_requests().rows) == 6


_WRITER = """
import sys
from pathlib import Path
from strix.tools.proxy.history_store import HistoryStore
from tests.test_history_store import _entry
with HistoryStore(Path(sys.argv[1])) as store:
    for _ in range(200):
        store.record(_entry(host=sys.argv[2]))
"""


def test_several_processes_write_while_one_reads(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    # All of them also create the file, as the proxy processes do.
    writers = [
        subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", _WRITER, str(path), f"writer{number}.test"],
            stderr=subprocess.PIPE,
        )
        for number in range(4)
    ]
    with HistoryStore(path) as store:
        while any(writer.poll() is None for writer in writers):
            store.list_requests(filter_="host:writer")
        for writer in writers:
            _, said = writer.communicate(timeout=30)
            assert writer.returncode == 0, said.decode()
        for number in range(4):
            assert (
                len(store.list_requests(filter_=f"host=writer{number}.test", first=999).rows) == 200
            )


def test_the_proxy_makes_the_same_tables() -> None:
    recorder = Path(__file__).parent.parent / "containers" / "proxy" / "recorder.go"
    assert _SCHEMA in recorder.read_text()


def test_a_page_says_how_many_match_in_all(
    store: HistoryStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    for number in range(9):
        store.record(_entry(host="a.test" if number % 3 else "b.test"))
    first = store.list_requests(filter_="host=a.test", first=2)
    after = store.list_requests(filter_="host=a.test", first=9, after=first.end_cursor)
    assert (first.total, after.total, len(after.rows)) == (6, 6, 4)
    assert store.list_requests(filter_="host=none", first=2).total == 0

    # Counting that takes too long gives the page without a number, and ends there.
    for _ in range(3000):
        store.record(_entry())
    monkeypatch.setattr(history_store, "_COUNT_SECONDS", -1)
    slow = store.list_requests(filter_="request~G", first=2)
    assert (len(slow.rows), slow.total) == (2, None)
    assert len(store.list_requests(first=1000).rows) == 1000


def test_a_note_comes_with_the_exchange(store: HistoryStore) -> None:
    number = store.record(replace(_entry(), error="the body was cut"))
    found = store.get_exchange(number)
    assert found is not None
    assert found.note == "the body was cut"


def test_requests_for_hints_come_without_long_bodies(store: HistoryStore) -> None:
    store.record(replace(_entry(), raw=b"x" * 100_000))
    (found,) = store.list_raw_requests("host=shop.test", first=5)
    assert len(found.raw) == 64 * 1024


def test_a_cut_address_says_so(store: HistoryStore) -> None:
    store.record(replace(_entry(path="/" + "p" * 5000), query="q" * 4000))
    (row,) = store.list_requests().rows
    assert row.request.path == "/" + "p" * 3999 + " (cut)"
    assert row.request.query == "q" * 4000


def test_raw_requests_come_newest_first(store: HistoryStore) -> None:
    for moment in (3.0, 1.0, 2.0):
        store.record(replace(_entry(), created_at=moment))
    assert [found.id for found in store.list_raw_requests("", first=2)] == ["1", "3"]
