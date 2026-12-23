"""The search language for recorded traffic."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.tools.proxy.history_filter import FilterError, compile_filter, describe_fields
from strix.tools.proxy.history_store import Answer, HistoryStore, Recording


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


# 2026-01-01T00:00:00Z, and one minute more for each entry.
_START = 1767225600.0


def _entry(
    minute: int, method: str, url: str, status: int | None, body: bytes = b"", **more: object
) -> Recording:
    host, _, target = url.partition("/")
    path, _, query = f"/{target}".partition("?")
    raw = f"{method} /{target} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
    answer = None
    if status is not None:
        answer = Answer(status, b"HTTP/1.1 %d X\r\n\r\n" % status + body, _START, minute * 10)
    values = {"source": "proxy", "port": 443, "is_tls": True, **more}
    return Recording(
        created_at=_START + minute * 60,
        host=host,
        method=method,
        path=path,
        query=query,
        raw=raw,
        answer=answer,
        error=None if answer else "refused",
        **values,  # type: ignore[arg-type]
    )


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[HistoryStore]:
    path: Path = tmp_path_factory.mktemp("history") / "history.db"
    with HistoryStore(path) as made:
        for entry in (
            _entry(1, "GET", "shop.test/api/orders/7?full=1", 200, b'{"Owner": "alice"}'),
            _entry(2, "POST", "shop.test/api/orders", 403, b'a \\ quote " here'),
            _entry(3, "GET", "cdn.shop.test/app.js", 200, b"\x00\xff secret=1"),
            _entry(4, "GET", "Shop.Test/Admin", 500, "\u00c4RGER".encode(), source="replay"),
            _entry(5, "GET", "other.test/slow", None, port=80, is_tls=False),
        ):
            made.record(entry)
        yield made


@pytest.mark.parametrize(
    ("text", "ids"),
    [
        ("", "12345"),
        ("host=shop.test", "124"),
        ("host:shop", "1234"),
        ("-host=shop.test", "35"),
        ("method:post", "2"),
        ("path=/admin", ""),
        ("path=/Admin", "4"),
        ("path:admin", "4"),
        ("path~^/api/orders/\\d+$", "1"),
        ('path~"^/(api|app)"', "123"),
        ("query:full", "1"),
        ("ext=JS", "3"),
        ("scheme=http", "5"),
        ("port=443 source:replay", "4"),
        ("status=200", "13"),
        ("status!=200", "245"),
        ("-status!=200", "13"),
        ("path!=/Admin host!=other.test", "123"),
        ("scheme!=https", "5"),
        ("-/api", "345"),
        ("-.js", "1245"),
        ("status:200", "13"),
        ("status>=400", "24"),
        ("status>=400 status<500", "2"),
        # A request without an answer has no status, so it is not one with 200.
        ("-status=200", "245"),
        ("NOT (status=200 OR status=403)", "45"),
        ("id>3", "45"),
        ("duration<=10", "1"),
        ("size>1", "1234"),
        ("time>=2026-01-01T00:04:00Z", "45"),
        ("time<2026-01-01T01:02:00+01:00", "1"),
        ("response:owner", "1"),
        ("response:secret", "3"),
        ("response~secret=\\d", "3"),
        ('response:"\\\\ quote \\" here"', "2"),
        ("request:cdn", "3"),
        ("alice", "1"),
        ("response:\u00e4rger", "4"),
        ("path:\u00c4", ""),
        ('"GET /app.js"', "3"),
        ('"status=200"', ""),
        ("method=GET (path:orders OR ext=js)", "13"),
        ("path:orders or ext=js and method=GET", "123"),
        ("path:orders AND method=GET", "1"),
        ("not not ext=js", "3"),
        ("-(-ext=js)", "3"),
    ],
)
def test_a_filter_finds(store: HistoryStore, text: str, ids: str) -> None:
    page = store.list_requests(filter_=text, sort_order="asc")

    assert "".join(row.request.id for row in page.rows) == ids


@pytest.mark.parametrize(
    ("text", "hint"),
    [
        ('req.host.eq:"shop.test"', 'no field "req.host.eq"'),
        ("https://shop.test/", "double quotes"),
        ("colour=red", "Fields: id, host"),
        ("path~^/(a|b)", "double quotes"),
        ('path="open', "double quotes"),
        ("status > 400", "no spaces"),
        ("host= shop.test", "no spaces"),
        ("status=abc", "whole number"),
        ("status=1234567890123456789", "whole number"),
        ("status~4..", "works with"),
        ("scheme=ftp", "one of: http, https"),
        ("time>yesterday", "2026-01-31"),
        ("status!= 200", "no spaces"),
        ('path~"a{99999999999}"', "Invalid regular expression"),
        ('path~"' + "(" * 1500 + ")" * 1500 + '"', "Invalid regular expression"),
        ("a OR " * 10 + "b", "more than 10 things"),
        ("path~[", "Invalid regular expression"),
        # Fine for text, but bodies are bytes.
        ("response~\\u00e9", "Invalid regular expression"),
        ("host=a OR", "term is missing"),
        ("AND host=a", "term is missing"),
        ("()", "term is missing"),
        ("(host=a", 'lacks a ")"'),
        ("host=a)", 'a ")" too many'),
        ('""', "empty text"),
        ("host=\ud800", "not valid text"),
        ("(" * 40 + "a" + ")" * 40, "nested"),
        ("-" * 40 + "(a)", "Cannot read"),
        ("NOT " * 40 + "a", "nested"),
        ("id=1 " * 300, "more than 200 terms"),
        ("a" * 5000, "longer than"),
    ],
)
def test_a_filter_that_cannot_be_read_says_how_to_write_it(text: str, hint: str) -> None:
    with pytest.raises(FilterError) as caught:
        compile_filter(text)

    assert hint in str(caught.value)


def test_values_never_become_sql(store: HistoryStore) -> None:
    value = "x' OR 1=1 --"
    found = compile_filter(f'path="{value}" OR "{value}" OR host~"{value}"')

    assert value not in found.sql
    assert store.list_requests(filter_=f'path="{value}"').rows == []


def test_the_largest_filter_still_runs(store: HistoryStore) -> None:
    largest = "(" * 29 + " OR ".join(["path:x"] * 200) + ")" * 29

    assert store.list_requests(filter_=largest).rows == []


def _found(store: HistoryStore, filter_: str) -> list[str]:
    rows = store.list_requests(filter_=filter_, sort_by="timestamp", sort_order="asc").rows
    return [row.request.id for row in rows]


@pytest.mark.parametrize(
    ("filter_", "found"),
    [
        ("protocol=http1 status:*", ["1", "2", "3", "4"]),
        ("protocol=websocket", []),
        ("response:*", ["1", "2", "3", "4"]),
        ("-response:*", ["5"]),
        ("status:*", ["1", "2", "3", "4"]),
        ("query:*", ["1"]),
        ('request:"*"', []),  # in quotes it is an asterisk
        ("time=2026-01-01T00:02:00Z", ["2"]),
        ("time!=2026-01-01T00:02:00Z", ["1", "3", "4", "5"]),
        ("time=2026-01-01", ["1", "2", "3", "4", "5"]),
        ("time=2025-12-31", []),
    ],
)
def test_existence_and_equal_times(store: HistoryStore, filter_: str, found: list[str]) -> None:
    assert _found(store, filter_) == found


def test_times_can_count_back_from_now(
    store: HistoryStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("time.time", lambda: _START + 5 * 60)

    assert _found(store, "time>=-2m") == ["3", "4", "5"]
    assert _found(store, "time<-120s") == ["1", "2"]
    assert _found(store, "time>=-1h time<=-3m") == ["1", "2"]
    assert len(_found(store, "time>=-999999w")) == 5


@pytest.mark.parametrize(
    ("filter_", "code", "suggestion"),
    [
        ("request>=400", "invalid_operator", "request:400"),
        ('request="api key"', "invalid_operator", 'request:"api key"'),
        (r'request="a \\ \" b"', "invalid_operator", r'request:"a \\ \" b"'),
        ("time:2026-01-01", "invalid_operator", "time=2026-01-01"),
        ("time:-1h", "invalid_operator", "time>=-1h"),
        ("time=-1h", "invalid_value", "time>=-1h"),
        ("request!=admin", "invalid_operator", "-request:admin"),
        ("hots:*", "unknown_field", "host:*"),
        ("status~4..", "invalid_operator", ""),
        ("stauts=200", "unknown_field", "status=200"),
        ("elephant=200", "unknown_field", ""),
        ("status=many", "invalid_value", ""),
        ("time>=-1y", "invalid_value", ""),
        ("path~(", "syntax", ""),
        ('path~"("', "invalid_value", ""),
        ("a " * 201, "limit", ""),
    ],
)
def test_an_error_names_its_kind_and_a_filter_that_works(
    filter_: str, code: str, suggestion: str
) -> None:
    with pytest.raises(FilterError) as caught:
        compile_filter(filter_)

    assert (caught.value.code, caught.value.suggestion) == (code, suggestion)
    assert suggestion in str(caught.value)
    compile_filter(suggestion)


def test_the_description_of_the_fields_is_true() -> None:
    values = {"text": "x", "number": "1", "time": "2026-01-01"}
    values |= {"scheme": "https", "source": "replay", "protocol": "http2"}
    fields = describe_fields()

    for name, field in fields.items():
        value = {"scheme": "https", "source": "replay", "protocol": "http2"}.get(name) or values[
            str(field["type"])
        ]
        assert field["description"]
        for operator in (":", "=", "!=", "~", ">", ">=", "<", "<="):
            if operator in field["operators"]:  # type: ignore[operator]
                compile_filter(f"{name}{operator}{value}")
            else:
                with pytest.raises(FilterError, match="works with"):
                    compile_filter(f"{name}{operator}{value}")
