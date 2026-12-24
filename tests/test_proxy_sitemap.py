"""The recorded traffic as a tree of hosts, folders and endpoints."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.tools.proxy.backend import ProxyError
from strix.tools.proxy.history_store import Answer, HistoryStore, Recording
from strix.tools.proxy.sitemap import Place
from tests.proxy_fakes import StoreBackend


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def traffic(tmp_path: Path) -> StoreBackend:
    return StoreBackend(tmp_path)


@pytest.fixture
def store(traffic: StoreBackend) -> Iterator[HistoryStore]:
    with HistoryStore(traffic.path) as opened:
        yield opened


def _get(traffic: StoreBackend, path: str, status: int | None = 200, **more: Any) -> None:
    method = more.pop("method", "GET")
    response = None if status is None else f"HTTP/1.1 {status} X\r\n\r\n"
    traffic.add(f"{method} {path} HTTP/1.1\r\n\r\n", response, **more)


def _ids(page: dict[str, Any]) -> list[str]:
    return [entry["id"] for entry in page["entries"]]


def test_hosts_folders_and_endpoints(traffic: StoreBackend, store: HistoryStore) -> None:
    for path in ("/", "/api/users", "/api/users", "/api/v2/a", "/about"):
        _get(traffic, path)
    _get(traffic, "/api/users", 201, method="POST")
    _get(traffic, "/", host="SHOP.test", port=80, is_tls=False)

    assert _ids(store.sitemap()) == ["http://shop.test:80/", "https://shop.test:443/"]
    root = store.sitemap(parent_id="https://shop.test:443/")
    assert _ids(root) == [
        "https://shop.test:443/api/",
        "GET https://shop.test:443/",
        "GET https://shop.test:443/about",
    ]
    assert (root["entries"][0]["endpoints"], root["entries"][0]["requests"]) == (3, 4)
    api = store.sitemap(parent_id="https://shop.test:443/api/")
    assert _ids(api) == [
        "https://shop.test:443/api/v2/",
        "GET https://shop.test:443/api/users",
        "POST https://shop.test:443/api/users",
    ]
    assert (api["entries"][1]["requests"], api["entries"][1]["last_request_id"]) == (2, "3")
    assert len(store.sitemap(parent_id="https://shop.test:443/", depth="ALL")["entries"]) == 5


def test_an_id_can_be_written_by_hand(traffic: StoreBackend, store: HistoryStore) -> None:
    _get(traffic, "/api/users")
    _get(traffic, "/apiary")
    for written in ("https://shop.test/api", "https://SHOP.test:443/api/"):
        assert _ids(store.sitemap(parent_id=written)) == ["GET https://shop.test:443/api/users"]
    for wrong in ("7", "", " ", "ftp://x/", "https://", "https://:443/", "https://t:123456/"):
        with pytest.raises(ProxyError, match="no sitemap entry"):
            store.sitemap_entry(wrong)
    with pytest.raises(ProxyError, match="There is no sitemap entry"):
        store.sitemap_entry("https://shop.test/never")


@pytest.mark.parametrize(
    "entry_id",
    [
        "https://[::1]:8443/",
        "GET http://t:80//a/../b;c?",
        "https://t:443/a%2fb/",
        "PURGE http://t:1/",
    ],
)
def test_an_id_is_read_as_it_was_written(entry_id: str) -> None:
    assert str(Place.parse(entry_id)) == entry_id


def test_guesses_that_found_nothing_are_counted_not_shown(
    traffic: StoreBackend, store: HistoryStore
) -> None:
    _get(traffic, "/real")
    _get(traffic, "/login", 403)
    for number in range(50):
        _get(traffic, f"/guess{number}", 404)
    _get(traffic, "/dead", None)
    _get(traffic, "/sometimes", 404)
    _get(traffic, "/sometimes", 200)

    page = store.sitemap(parent_id="https://shop.test/")
    assert [entry["label"] for entry in page["entries"]] == [
        "GET /login",
        "GET /real",
        "GET /sometimes",
    ]
    assert page["entries"][2]["status_codes"] == [200, 404]
    assert page["hidden_without_content"] == 51


def test_a_long_list_comes_in_pages(traffic: StoreBackend, store: HistoryStore) -> None:
    for number in range(65):
        _get(traffic, f"/p{number:02}")
    pages = [store.sitemap(parent_id="https://shop.test/", page=page) for page in (1, 2, 3, 4)]
    assert [len(page["entries"]) for page in pages] == [30, 30, 5, 0]
    assert [page["has_more"] for page in pages] == [True, True, False, False]
    assert len({entry for page in pages for entry in _ids(page)}) == pages[0]["total_count"] == 65


@pytest.mark.parametrize(
    ("content_type", "body", "names"),
    [
        ("application/x-www-form-urlencoded", "a=1&b=&a=2", ["a", "b"]),
        ("application/json; charset=utf-8", '{"user": {"id": 1}, "x": 2}', ["user", "x"]),
        ("application/json", "[1, 2]", []),
        ("application/json", "{broken", []),
        ("application/json", "[" * 100_000, []),
        (
            "multipart/form-data; boundary=x",
            '--x\r\nContent-Disposition: form-data; name="f"',
            ["f"],
        ),
        ("text/plain", "a=1", []),
    ],
)
def test_an_endpoint_names_its_inputs(
    traffic: StoreBackend, store: HistoryStore, content_type: str, body: str, names: list[str]
) -> None:
    traffic.add(f"POST /form?q=1&empty HTTP/1.1\r\nContent-Type: {content_type}\r\n\r\n{body}")
    entry = store.sitemap_entry("POST https://shop.test/form")["entry"]
    assert entry["parameters"] == {"query": ["q", "empty"], "body": names}
    assert entry["related_requests"]["total_count"] == 1
    assert entry["related_requests"]["requests"][0]["query"] == "q=1&empty"


@pytest.mark.parametrize(
    "body",
    ["&".join(f"f{n}=1" for n in range(1500)), "a=1&b=" + "x" * 70_000],
    ids=["many fields", "large body"],
)
def test_inputs_that_were_not_all_read_are_no_secret(
    traffic: StoreBackend, store: HistoryStore, body: str
) -> None:
    form = "Content-Type: application/x-www-form-urlencoded"
    traffic.add(f"POST /form HTTP/1.1\r\n{form}\r\n\r\n{body}")
    entry = store.sitemap_entry("POST https://shop.test/form")["entry"]
    assert entry["parameters"]["body"][0] == body.partition("=")[0]
    assert "may be more inputs" in entry["parameters_note"]
    traffic.add(f"POST /small HTTP/1.1\r\n{form}\r\n\r\na=1")
    small = store.sitemap_entry("POST https://shop.test/small")["entry"]
    assert "parameters_note" not in small


def test_websocket_messages_are_no_endpoints(traffic: StoreBackend, store: HistoryStore) -> None:
    traffic.add("GET /ws HTTP/1.1\r\n\r\n", protocol="websocket", method="WEBSOCKET")
    assert store.sitemap()["entries"] == []


def test_a_folder_does_not_swallow_its_neighbours(
    traffic: StoreBackend, store: HistoryStore
) -> None:
    # In LIKE and GLOB patterns these characters would match others.
    for path in ("/a_b/x", "/aXb/y", "/a%/z", "/a*/w", "/[a]/v"):
        _get(traffic, path)
    for folder, endpoint in {"/a_b/": "x", "/a%/": "z", "/a*/": "w", "/[a]/": "v"}.items():
        assert _ids(store.sitemap(parent_id=f"https://shop.test{folder}")) == [
            f"GET https://shop.test:443{folder}{endpoint}"
        ]


def test_a_host_in_other_letters_is_the_same_place(store: HistoryStore) -> None:
    for host in ("Case.test", "case.test"):
        store.record(
            Recording(
                1.0,
                "proxy",
                host,
                443,
                is_tls=True,
                method="GET",
                path="/x",
                query="",
                raw=b"GET /x",
                answer=Answer(200, b"HTTP/1.1 200 OK\r\n\r\n", 1.0),
            )
        )
    listed = store.sitemap(parent_id="https://case.test:443/")
    assert len(listed["entries"]) == 1
