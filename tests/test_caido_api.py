"""The Caido helpers: what is replayed where, how answers are read, sitemap and scopes."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Self

import pytest

from strix.core import scope_policy
from strix.core.scope_policy import ScopePolicy
from strix.tools.proxy import caido_api


if TYPE_CHECKING:
    from collections.abc import Iterator

CAPTURED = (
    b"POST /api/orders?id=1 HTTP/1.1\r\nHost: shop.example.com\r\nCookie: sid=1; lang=en\r\n"
    b"Content-Length: 3\r\n\r\na=1"
)


class _Caido:
    """A Caido that holds one captured request and answers every replay."""

    def __init__(self, raw: bytes | None = CAPTURED) -> None:
        self.sent: list[dict[str, Any]] = []
        self.closed = False
        original = SimpleNamespace(raw=raw, host="shop.example.com", port=443, is_tls=True)
        answer = SimpleNamespace(
            request=SimpleNamespace(id=8), response=SimpleNamespace(raw=b"ok"), error=None
        )
        self._original = SimpleNamespace(request=original)
        self.request = SimpleNamespace(get=self._get)
        self.replay = SimpleNamespace(
            sessions=SimpleNamespace(create=self._returns(SimpleNamespace(id="s"))),
            entries=SimpleNamespace(get=self._returns(answer)),
        )
        self.graphql = SimpleNamespace(mutation=self._mutation)

    async def _get(self, _request_id: str, options: Any) -> Any:
        # The real SDK fails on an answer that lacks one of the two.
        assert (options.request_raw, options.response_raw) == (True, True)
        return self._original

    @staticmethod
    def _returns(value: Any) -> Any:
        async def call(*_: Any) -> Any:
            return value

        return call

    async def _mutation(self, _document: str, variables: dict[str, Any]) -> Any:
        self.sent.append(variables["input"])
        return {"startReplayTask": {"error": None, "task": {"replayEntry": {"id": "e"}}}}

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture
def caido(monkeypatch: pytest.MonkeyPatch) -> _Caido:
    client = _Caido()
    monkeypatch.setattr(caido_api, "_CLIENT_CACHE", {"default": client})
    return client


@pytest.fixture
def _hard_scope() -> Iterator[None]:
    target = {"type": "web_application", "details": {"target_url": "https://shop.example.com"}}
    scope_policy.set_scan_scope(ScopePolicy.build([target], [], []))
    yield
    scope_policy.set_scan_scope(None)


def _raw(sent: dict[str, Any]) -> bytes:
    return base64.b64decode(sent["raw"])


async def test_a_replay_changes_only_what_was_asked_for(caido: _Caido) -> None:
    result = await caido_api.repeat_request(
        "7", modifications={"cookies": {"sid": "2"}, "body": "a=10", "params": {"id": "2"}}
    )

    assert (result["status"], result["request_id"]) == ("DONE", "8")
    (sent,) = caido.sent
    assert sent["connection"] == {
        "host": "shop.example.com",
        "port": 443,
        "isTLS": True,
        "SNI": None,
    }
    head, _, body = _raw(sent).partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    assert lines[0] == "POST /api/orders?id=2 HTTP/1.1"
    assert "Cookie: sid=2; lang=en" in lines
    assert "Content-Length: 4" in lines
    assert body == b"a=10"


async def _sends(caido: _Caido, raw: bytes) -> dict[str, Any]:
    connection: Any = SimpleNamespace(host="t", port=80, is_tls=False, sni=None)
    client: Any = caido
    await caido_api.replay_send_raw(client, raw=raw, connection=connection)
    return caido.sent[-1]


@pytest.mark.parametrize(
    ("headers", "closes"),
    [
        (b"", True),
        (b"Connection: keep-alive\r\n", True),
        (b"connection: Close\r\n", True),
        # The value is the attack, or the upgrade needs it: nothing may touch it.
        (b"Connection: close, X-Forwarded-For\r\n", False),
        (b"Connection: Upgrade\r\nUpgrade: h2c\r\n", False),
        (b"Upgrade: h2c\r\n", False),
        (b"Connection: close\r\nConnection: X-Real-IP\r\n", False),
    ],
)
async def test_a_replay_does_not_wait_on_an_open_connection(
    caido: _Caido, headers: bytes, closes: bool
) -> None:
    raw = b"POST / HTTP/1.1\r\nHost: t\r\n" + headers + b"\r\nConnection: in the body"
    sent = await _sends(caido, raw)
    assert sent["settings"]["connectionClose"] is closes
    assert _raw(sent) == raw


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /a%0d%0aX:1 HTTP/1.1\r\nHost: t\r\n\r\n",
        b"GET /?next=%250D%250Ax HTTP/1.1\r\nHost: t\r\n\r\n",
        b"GET /%E5%98%8A%E5%98%8Dx HTTP/1.1\r\nHost: t\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 22\r\n\r\nGET /admin HTTP/1.1\r\nX",
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\n\r\na",
    ],
)
async def test_a_second_answer_to_a_split_request_is_not_cut_off(caido: _Caido, raw: bytes) -> None:
    assert (await _sends(caido, raw))["settings"]["connectionClose"] is False


@pytest.mark.parametrize(
    "target",
    ["/admin;x.css?a=1", "/a/../b/%2e%2e", "/a/..;/b;c", '/a|b"<?x={{7*7}}', "//b", "/?q=a%0ab&q="],
)
def test_the_path_and_query_are_sent_as_written(target: str) -> None:
    _, raw = caido_api.build_raw_request(method="GET", url=f"http://t{target}", headers={}, body="")
    assert raw.split(b"\r\n")[0].decode() == f"GET {target} HTTP/1.1"


def test_changed_parameters_leave_the_others_alone() -> None:
    changed = caido_api.apply_modifications(
        {"method": "GET", "headers": {}, "body": ""},
        {"params": {"id": "2", "new": "3"}},
        "https://t/a;v=1?debug&id=1&role=a%20b;c&role=b&id=9&e=",
    )
    assert changed["url"] == "https://t/a;v=1?debug&id=2&role=a%20b;c&role=b&e=&new=3"


@pytest.mark.usefixtures("_hard_scope")
@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/api",
        "https://shop.example.com.evil.example/",
        "https://shop.example.com@evil.example/",
    ],
)
async def test_a_replay_never_leaves_a_hard_scope(caido: _Caido, url: str) -> None:
    with pytest.raises(ValueError, match="Not sent"):
        await caido_api.repeat_request("7", modifications={"url": url})
    assert caido.sent == []


@pytest.mark.usefixtures("_hard_scope")
async def test_a_replay_inside_a_hard_scope_is_sent(caido: _Caido) -> None:
    await caido_api.repeat_request("7")
    assert len(caido.sent) == 1


async def test_a_request_caido_does_not_have_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _Caido(raw=None)
    monkeypatch.setattr(caido_api, "_CLIENT_CACHE", {"default": client})
    with pytest.raises(ValueError, match="Request 7 not found"):
        await caido_api.repeat_request("7")
    assert client.sent == []


def test_a_response_is_read_with_its_real_length() -> None:
    body = "ü" * (caido_api._RESPONSE_BODY_MAX_CHARS + 1)
    raw = b"HTTP/1.1 201 Created\r\nX-A: b:c\r\nbroken line\r\n\r\n" + body.encode()
    parsed = caido_api.parse_raw_response(raw)
    assert parsed is not None
    assert (parsed["status_code"], parsed["headers"]) == (201, {"X-A": "b:c"})
    assert parsed["length"] == len(body.encode())
    assert parsed["body_truncated"] is True
    assert len(parsed["body"]) == caido_api._RESPONSE_BODY_MAX_CHARS


@pytest.mark.parametrize("raw", [None, b"", b"garbage", b"HTTP/1.1 abc\r\n\r\n"])
def test_an_unreadable_response_is_none(raw: bytes | None) -> None:
    assert caido_api.parse_raw_response(raw) is None


class _Reply:
    def __init__(self, payload: Any) -> None:
        self._payload = payload

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def read(self) -> bytes:
        return json.dumps(self._payload).encode()


def test_the_guest_login_asks_the_configured_caido(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def urlopen(request: Any, timeout: float) -> _Reply:
        assert timeout
        asked.append(request.full_url)
        return _Reply({"data": {"loginAsGuest": {"token": {"accessToken": "t"}}}})

    monkeypatch.setattr(caido_api.urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("STRIX_CAIDO_URL", "http://127.0.0.1:9000/")
    assert caido_api._login_as_guest() == "t"
    assert asked == ["http://127.0.0.1:9000/graphql"]

    monkeypatch.setenv("STRIX_CAIDO_URL", "file:///etc/passwd")
    with pytest.raises(ValueError, match="Invalid Caido URL"):
        caido_api._login_as_guest()
    assert len(asked) == 1


async def test_a_closed_client_is_not_used_again(caido: _Caido) -> None:
    assert await caido_api.get_client() is caido  # type: ignore[comparison-overlap]
    await caido_api.close_client()
    assert caido.closed
    assert caido_api._CLIENT_CACHE == {}
    await caido_api.close_client()  # nothing left to close


class _Scopes:
    """Notes each call with the options object of the real SDK."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def __getattr__(self, name: str) -> Any:
        async def call(*args: Any) -> str:
            self.calls.append((name, *args))
            return name

        return call


async def test_scope_rules_reach_caido(monkeypatch: pytest.MonkeyPatch) -> None:
    scopes = _Scopes()
    client = SimpleNamespace(scope=scopes)
    monkeypatch.setattr(caido_api, "_CLIENT_CACHE", {"default": client})

    assert await caido_api.scope_rules("list") == "list"
    assert await caido_api.scope_rules("get", scope_id="1") == "get"
    await caido_api.scope_rules("create", scope_name="shop", allowlist=["*.example.com"])
    await caido_api.scope_rules("update", scope_id="1", scope_name="new", denylist=["*.png"])
    assert await caido_api.scope_rules("delete", scope_id="1") == {"deleted": "1"}

    assert [call[0] for call in scopes.calls] == ["list", "get", "create", "update", "delete"]
    created, updated = scopes.calls[2][1], scopes.calls[3][2]
    assert (created.name, created.allowlist, created.denylist) == ("shop", ["*.example.com"], [])
    assert (updated.name, updated.allowlist, updated.denylist) == ("new", [], ["*.png"])


@pytest.mark.parametrize(
    ("action", "given"),
    [
        ("get", {}),
        ("create", {}),
        ("update", {"scope_id": "1"}),
        ("update", {"scope_name": "x"}),
        ("delete", {}),
        ("wipe", {}),
    ],
)
async def test_an_incomplete_scope_call_reaches_nothing(
    monkeypatch: pytest.MonkeyPatch, action: Any, given: dict[str, str]
) -> None:
    scopes = _Scopes()
    client = SimpleNamespace(scope=scopes)
    monkeypatch.setattr(caido_api, "_CLIENT_CACHE", {"default": client})
    with pytest.raises(ValueError, match=r"required for|Unknown action"):
        await caido_api.scope_rules(action, **given)
    assert scopes.calls == []


def _answers(monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]) -> list[dict[str, Any]]:
    asked: list[dict[str, Any]] = []

    async def query(_document: str, variables: dict[str, Any]) -> dict[str, Any]:
        asked.append(variables)
        return payload

    client = SimpleNamespace(graphql=SimpleNamespace(query=query))
    monkeypatch.setattr(caido_api, "_CLIENT_CACHE", {"default": client})
    return asked


def _node(number: int, **more: Any) -> dict[str, Any]:
    return {
        "id": str(number),
        "kind": "REQUEST",
        "label": f"/{number}",
        "hasDescendants": False,
        **more,
    }


async def test_the_sitemap_is_read_page_by_page(monkeypatch: pytest.MonkeyPatch) -> None:
    count = caido_api._SITEMAP_PAGE_SIZE + 1
    edges = [{"node": _node(number)} for number in range(count)]
    entries = {"edges": edges, "count": {"value": count}}
    asked = _answers(monkeypatch, {"sitemapDescendantEntries": entries})

    first = await caido_api.list_sitemap(parent_id="p", depth="ALL")
    last = await caido_api.list_sitemap(parent_id="p", depth="ALL", page=2)

    assert asked[0] == {"parentId": "p", "depth": "ALL"}
    assert (first["total_pages"], first["has_more"], last["has_more"]) == (2, True, False)
    shown = [entry["id"] for entry in first["entries"] + last["entries"]]
    assert shown == [str(number) for number in range(count)]


async def test_the_roots_carry_port_and_encryption(monkeypatch: pytest.MonkeyPatch) -> None:
    node = _node(1, metadata={"isTls": False, "port": 8080}, request=None)
    entries = {"edges": [{"node": node}], "count": {"value": 1}}
    asked = _answers(monkeypatch, {"sitemapRootEntries": entries})
    (entry,) = (await caido_api.list_sitemap(scope_id="s"))["entries"]
    assert asked == [{"scopeId": "s"}]
    assert entry["metadata"] == {"is_tls": False, "port": 8080}


async def test_a_sitemap_entry_lists_its_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    response = {"statusCode": 200, "length": 5, "roundtripTime": 12}
    primary = {"method": "GET", "path": "/1", "response": response}
    related = {"edges": [{"node": primary}, {"node": {}}], "count": {"value": 40}}
    _answers(monkeypatch, {"sitemapEntry": _node(1, request=primary, requests=related)})

    entry = (await caido_api.view_sitemap_entry("1"))["entry"]
    assert entry["request"]["response"] == {"status_code": 200, "length": 5, "roundtrip_ms": 12}
    summary = {"method": "GET", "path": "/1", "status_code": 200}
    assert entry["related_requests"] == {"requests": [summary], "total_count": 40}

    _answers(monkeypatch, {"sitemapEntry": None})
    assert (await caido_api.view_sitemap_entry("9"))["success"] is False
