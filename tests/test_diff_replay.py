"""diff_replay: response comparison, the engine against bench_shop, and the tool wrapper."""

from __future__ import annotations

import gzip
import json
import threading
import urllib.error
import urllib.request
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from benchmarks.bench_shop.app import make_server
from strix.agents import factory
from strix.core.http_diff import (
    HttpResponse,
    canaries,
    classify_access,
    looks_denied,
    volatile_paths,
)
from strix.report.state import ReportState
from strix.tools.coverage.tools import get_coverage_entries, hydrate_coverage_from_disk
from strix.tools.diff_replay import engine
from strix.tools.diff_replay import tools as dr_tools
from strix.tools.diff_replay.engine import (
    CapturedRequest,
    SentResponse,
    run_diff_replay,
    swap_identity,
)
from strix.tools.proxy import caido_api
from strix.tools.proxy.replay_transport import parse_response


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _json(status: int, payload: Any, **headers: str) -> HttpResponse:
    return HttpResponse(status, dict(headers), json.dumps(payload))


# -- http_diff ------------------------------------------------------------------


def test_volatile_fields_and_small_values_are_not_canaries() -> None:
    first = _json(200, {"email": "bob@shop.test", "ts": "2026-12-12T10:00:01", "n": 3, "ok": True})
    second = _json(200, {"email": "bob@shop.test", "ts": "2026-12-12T10:00:02", "n": 3, "ok": True})
    volatile = volatile_paths(first, second)
    assert volatile == {"$.ts"}
    assert canaries(first, volatile) == {"bob@shop.test"}


@pytest.mark.parametrize(
    ("response", "denied"),
    [
        (_json(403, {"error": "forbidden"}), True),
        (_json(404, {"error": "no such order"}), True),
        (HttpResponse(302, {"Location": "/login?next=/orders"}, ""), True),
        (HttpResponse(302, {"Location": "/orders/2"}, ""), False),
        (HttpResponse(200, {}, '<form><input type="password" name="pw"></form>'), True),
        (_json(200, {"error": "not allowed", "code": 7}), True),
        (_json(200, {"status": "ok", "data": {"id": 1}}), False),
        (_json(200, []), False),
    ],
)
def test_looks_denied(response: HttpResponse, denied: bool) -> None:
    assert looks_denied(response) is denied


def test_classify_access() -> None:
    owner = _json(200, {"id": 12, "address": "2 Bob Ave", "item": "Monitor", "total": 300})
    assert classify_access(owner, owner).access == "same_data"
    other = _json(200, {"id": 11, "address": "1 Alice St", "item": "Keyboard", "total": 120})
    result = classify_access(owner, other)
    assert (result.access, result.overlap) == ("different_data", 0.0)
    assert classify_access(owner, _json(500, {})).access == "error"
    assert classify_access(owner, _json(401, {})).access == "denied"
    assert classify_access(_json(404, {}), owner).access == "inconclusive"
    # No distinctive values: whole bodies are compared, but tiny ones prove nothing.
    tiny = _json(200, {"ok": True})
    assert classify_access(tiny, tiny).access == "inconclusive"
    assert classify_access(_json(200, []), _json(200, [])).access == "inconclusive"
    flags = _json(200, {"ok": True, "beta": False, "n": 1})
    assert classify_access(flags, flags).access == "same_data"
    # Part of the owner's data: never read as "the caller's own data".
    mixed = _json(200, {"id": 11, "address": "2 Bob Ave", "item": "Keyboard", "total": 120})
    assert classify_access(owner, mixed).access == "partial_overlap"
    # Non-JSON bodies are compared by their longer words.
    page = HttpResponse(200, {}, "<p>Invoice for customer bob@shop.test, IBAN DE001111</p>")
    assert classify_access(page, page).access == "same_data"
    # Shared navigation does not make two different pages the same.
    nav = "<nav>Dashboard Settings Invoices Account Logout</nav><script>var tracking=1</script>"
    own = HttpResponse(200, {}, nav + "<p>customer bob@shop.test IBAN DE001111</p>")
    other = HttpResponse(200, {}, nav + "<p>customer alice@shop.test IBAN DE002222</p>")
    assert classify_access(own, other).access != "same_data"


def test_credential_names_cover_common_auth_headers() -> None:
    headers = {
        "X-CSRF-Token": "c",
        "X-Auth-User": "u",
        "X-JWT": "j",
        "Proxy-Authorization": "p",
        "Content-Type": "application/json",
    }
    assert swap_identity(headers, {}) == {"Content-Type": "application/json"}


def test_swap_identity_replaces_every_credential_header() -> None:
    headers = {"Cookie": "s=owner", "X-Api-Key": "k", "Accept": "*/*"}
    assert swap_identity(headers, {"Authorization": "Bearer other"}) == {
        "Accept": "*/*",
        "Authorization": "Bearer other",
    }
    assert swap_identity(headers, {}) == {"Accept": "*/*"}


# -- engine against bench_shop ------------------------------------------------------


class ShopTransport:
    """Captured requests in memory, replays over HTTP to a local bench_shop."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.captured: dict[str, CapturedRequest] = {}
        self.sent: list[tuple[str, str]] = []

    def capture(self, rid: str, token: str, method: str, path: str, body: str = "") -> None:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.captured[rid] = CapturedRequest(rid, method, self.base + path, headers, body)

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        return self.captured.get(request_id)

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        self.sent.append((method, url))
        data = body.encode() if body else None
        request = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with urllib.request.urlopen(request, timeout=5) as resp:  # noqa: S310  # nosec B310
                return SentResponse(
                    HttpResponse(resp.status, dict(resp.headers), resp.read().decode()),
                    request_id=f"replay-{len(self.sent)}",
                )
        except urllib.error.HTTPError as error:
            return SentResponse(
                HttpResponse(error.code, dict(error.headers), error.read().decode())
            )


def _login(base: str, user: str) -> str:
    body = json.dumps({"username": user, "password": f"{user}-pass"}).encode()
    request = urllib.request.Request(base + "/api/login", data=body, method="POST")  # noqa: S310
    with urllib.request.urlopen(request, timeout=5) as resp:  # noqa: S310  # nosec B310
        return str(json.loads(resp.read())["token"])


@pytest.fixture
def shop() -> Iterator[ShopTransport]:
    server = make_server()
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    host, port = server.server_address[:2]
    base = f"http://{host!s}:{port}"
    transport = ShopTransport(base)
    tokens = {user: _login(base, user) for user in ("alice", "bob", "carol")}
    transport.capture("o12", tokens["bob"], "GET", "/api/orders/12")
    transport.capture("i22", tokens["bob"], "GET", "/api/invoices/22")
    transport.capture("p1", tokens["bob"], "GET", "/api/products/1")
    transport.capture("ol", tokens["bob"], "GET", "/api/orders?user=2")
    transport.capture("u3", tokens["carol"], "GET", "/api/users/3")
    transport.capture("pub", "", "GET", "/api/products/2")
    transport.capture("me-alice", tokens["alice"], "GET", "/api/me")
    transport.capture("me-bob", tokens["bob"], "GET", "/api/me")
    transport.capture("expired", "not-a-token", "GET", "/api/me")
    transport.capture("refund", tokens["bob"], "POST", "/api/admin/refund", '{"order_id": 12}')
    try:
        yield transport
    finally:
        server.shutdown()
        server.server_close()


def _verdicts(result: dict[str, Any]) -> dict[str, str]:
    return {t["request_id"]: t["verdict"] for t in result["targets"]}


async def test_engine_separates_seeded_bugs_from_decoys(shop: ShopTransport) -> None:
    targets = ["o12", "i22", "p1", "ol", "u3", "pub", "refund", "missing"]
    result = await run_diff_replay(shop, targets, ["me-alice", "anonymous", "expired"])

    assert _verdicts(result) == {
        "o12": "other_identity_gets_owner_data",  # BS-01
        "u3": "other_identity_gets_owner_data",  # BS-09
        "i22": "enforced",  # BD-01
        "ol": "scoped_to_caller",  # BD-03: ?user= ignored, alice gets her own orders
        "p1": "same_data_without_login",  # BD-02: public catalogue, the agent judges
        "pub": "public",  # captured without credentials
        "refund": "skipped",  # POST, not replayed by default
        "missing": "skipped",
    }
    identities = {i["identity"]: i for i in result["identities"]}
    assert identities["req:expired"]["usable"] is False
    assert "session expired" in identities["req:expired"]["note"]
    assert identities["req:me-alice"]["usable"] is True
    o12 = next(t for t in result["targets"] if t["request_id"] == "o12")
    alice = next(r for r in o12["results"] if r["identity"] == "req:me-alice")
    assert alice["overlap"] == 1.0
    assert alice["replay_request_id"].startswith("replay-")
    # No result for the unusable identity, and no POST was sent.
    assert all(
        r["identity"] != "req:expired" for t in result["targets"] for r in t.get("results", [])
    )
    assert all(method == "GET" for method, _ in shop.sent)


async def test_engine_skips_the_owner_itself(shop: ShopTransport) -> None:
    result = await run_diff_replay(shop, ["o12"], ["me-bob", "anonymous"])
    assert [r["identity"] for r in result["targets"][0]["results"]] == ["anonymous"]
    assert result["targets"][0]["verdict"] == "enforced"


async def test_unsafe_replays_need_the_flag_and_the_check(shop: ShopTransport) -> None:
    checked: list[dict[str, Any]] = []

    async def refuse(arguments: dict[str, Any]) -> str | None:
        checked.append(arguments)
        return "not on production data"

    blocked = await run_diff_replay(
        shop, ["refund"], ["me-alice"], include_unsafe_methods=True, approve=refuse
    )
    assert blocked["targets"][0]["verdict"] == "inconclusive"
    assert "blocked" in blocked["targets"][0]["note"]
    assert checked[0]["method"] == "POST"
    assert not any(method == "POST" for method, _ in shop.sent)

    async def allow(_arguments: dict[str, Any]) -> str | None:
        return None

    allowed = await run_diff_replay(
        shop, ["refund"], ["me-alice", "anonymous"], include_unsafe_methods=True, approve=allow
    )
    # BS-02: a customer gets the same refund response as the owner.
    assert allowed["targets"][0]["verdict"] == "other_identity_gets_owner_data"


async def test_request_budget_is_enforced(
    shop: ShopTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "MAX_REQUESTS", 5)
    result = await run_diff_replay(shop, ["o12", "u3", "i22"], ["me-alice", "anonymous"])
    assert result["requests_sent"] == 5
    assert result["budget_exhausted"] is True
    assert _verdicts(result)["i22"] == "skipped"
    assert len(shop.sent) == 5


async def test_volatile_fields_do_not_hide_a_leak() -> None:
    calls = {"n": 0}

    class Clock:
        async def fetch(self, request_id: str) -> CapturedRequest | None:
            headers = {"Cookie": f"s={request_id}"}
            return CapturedRequest(request_id, "GET", "https://t.test/api/me", headers, "")

        async def send(
            self,
            method: str,
            url: str,
            headers: dict[str, str],
            body: str,
        ) -> SentResponse:
            del method, url, headers, body
            calls["n"] += 1
            payload = {"email": "owner@t.test", "name": "Owner Person", "csrf": f"tok{calls['n']}x"}
            return SentResponse(_json(200, payload))

    result = await run_diff_replay(Clock(), ["owner"], ["other"])
    target = result["targets"][0]
    assert target["verdict"] == "other_identity_gets_owner_data"
    assert target["results"][0]["overlap"] == 1.0


# -- tool wrapper ---------------------------------------------------------------------


@pytest.fixture
def stores(tmp_path: Path) -> Iterator[Path]:
    hydrate_coverage_from_disk(tmp_path)
    dr_tools.hydrate_authz_matrix(tmp_path)
    yield tmp_path
    dr_tools.hydrate_authz_matrix(None)


def test_parse_response() -> None:
    raw = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"a": 1}'
    parsed = parse_response(raw)
    assert parsed == HttpResponse(200, {"Content-Type": "application/json"}, '{"a": 1}')
    assert parse_response(b"HTTP/1.1 204 No Content\r\n\r\n") == HttpResponse(204, {}, "")
    assert parse_response(b"garbage") is None
    assert parse_response(None) is None


def test_matrix_persists_and_survives_a_corrupt_file(stores: Path) -> None:
    dr_tools._store(
        [
            {"request_id": "1", "verdict": "enforced", "results": []},
            {"request_id": "2", "verdict": "skipped", "note": "not found"},
        ]
    )
    saved = json.loads((stores / "authz_matrix.json").read_text())
    assert [entry["request_id"] for entry in saved] == ["1"]
    dr_tools.hydrate_authz_matrix(stores)
    assert [entry["request_id"] for entry in dr_tools.get_authz_matrix()] == ["1"]

    (stores / "authz_matrix.json").write_text("{not json", encoding="utf-8")
    dr_tools.hydrate_authz_matrix(stores)
    assert dr_tools.get_authz_matrix() == []
    assert (stores / "authz_matrix.json.corrupt").exists()


def _tool_ctx(**context: Any) -> ToolContext[Any]:
    return ToolContext(
        context={"agent_id": "agent-1", **context},
        tool_name="diff_replay",
        tool_call_id="call-1",
        tool_arguments="{}",
    )


@pytest.mark.usefixtures("stores")
async def test_tool_records_candidates_and_the_matrix(
    shop: ShopTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dr_tools, "CaidoTransport", lambda _client: shop)
    args = {"request_ids": ["o12", "i22", "p1"], "identities": ["me-alice", "anonymous"]}
    raw = await dr_tools.diff_replay.on_invoke_tool(
        _tool_ctx(caido_client=object()), json.dumps(args)
    )
    result = json.loads(cast("str", raw))

    assert result["success"] is True
    assert len(result["coverage_rows"]) == 2
    assert set(result["guidance"]) == {
        "other_identity_gets_owner_data",
        "enforced",
        "same_data_without_login",
    }
    rows = {e["surface"]: e for e in get_coverage_entries()}
    assert rows["GET /api/orders/12"]["outcome"] == "needs_follow_up"
    assert "another identity" in rows["GET /api/orders/12"]["risk_area"]
    assert "without login" in rows["GET /api/products/1"]["risk_area"]
    assert {e["request_id"] for e in dr_tools.get_authz_matrix()} == {"o12", "i22", "p1"}

    # Coverage rows are skipped when the coverage tools are off.
    raw = await dr_tools.diff_replay.on_invoke_tool(
        _tool_ctx(caido_client=object(), coverage_tools=False),
        json.dumps({"request_ids": ["u3"], "identities": ["me-alice"]}),
    )
    assert json.loads(cast("str", raw))["coverage_rows"] == []


async def test_tool_without_caido() -> None:
    raw = await dr_tools.diff_replay.on_invoke_tool(
        _tool_ctx(), json.dumps({"request_ids": ["1"], "identities": ["anonymous"]})
    )
    assert "Caido client not available" in cast("str", raw)


async def test_caido_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = SimpleNamespace(
        request=SimpleNamespace(
            raw=b"GET /api/orders/12 HTTP/1.1\r\nHost: shop.test\r\nCookie: s=1\r\n\r\n",
            host="shop.test",
            is_tls=True,
        )
    )
    sent: list[bytes] = []

    async def get_request(_client: Any, request_id: str, *, part: str) -> Any:
        del part
        return captured if request_id == "12" else None

    async def replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        del connection
        sent.append(raw)
        return {
            "status": "DONE",
            "request_id": "77",
            "response_raw": b'HTTP/1.1 200 OK\r\n\r\n{"id": 12}',
        }

    monkeypatch.setattr(caido_api, "get_request_with_client", get_request)
    monkeypatch.setattr(caido_api, "replay_send_raw", replay)
    transport = dr_tools.CaidoTransport(cast("Any", object()))

    request = await transport.fetch("12")
    assert request is not None
    assert (request.method, request.url) == ("GET", "https://shop.test/api/orders/12")
    assert request.headers["Cookie"] == "s=1"
    assert await transport.fetch("13") is None
    response = await transport.send("GET", request.url, {"Host": "shop.test"}, "")
    assert response.request_id == "77"
    assert response.response is not None
    assert response.response.body == '{"id": 12}'
    assert sent[0].startswith(b"GET /api/orders/12 HTTP/1.1")


@pytest.mark.usefixtures("stores")
def test_report_state_writes_the_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    dr_tools._store([{"request_id": "1", "verdict": "enforced", "results": []}])
    state = ReportState(run_name="authz-run")
    state.save_run_data(mark_complete=True)
    saved = json.loads((state.get_run_dir() / "authz_matrix.json").read_text())
    assert saved[0]["verdict"] == "enforced"


def test_diff_replay_is_a_proxy_tool() -> None:
    for is_root in (True, False):
        on = {t.name for t in factory.build_strix_agent(is_root=is_root).tools}
        off = {t.name for t in factory.build_strix_agent(is_root=is_root, proxy_tools=False).tools}
        assert "diff_replay" in on
        assert "diff_replay" not in off


def test_credentials_outside_headers_are_flagged() -> None:
    url = "https://t.test/api/me?access_token=abc&page=2"
    request = CapturedRequest("1", "POST", url, {}, '{"session": "x", "name": "y"}')
    assert engine.credentials_outside_headers(request) == ["access_token", "session"]
    form = CapturedRequest("2", "POST", "https://t.test/x", {}, "csrf_token=a&q=b")
    assert engine.credentials_outside_headers(form) == ["csrf_token"]


class _Scripted:
    """A transport whose replies come from a function, counting what was sent."""

    def __init__(self, reply: Any, requests: dict[str, CapturedRequest]) -> None:
        self.reply = reply
        self.requests = requests
        self.sent: list[dict[str, str]] = []

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        if request_id == "boom":
            raise RuntimeError("caido went away")
        return self.requests.get(request_id)

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        del method, url, body
        self.sent.append(headers)
        return cast("SentResponse", self.reply(headers))


def _req(
    rid: str, method: str = "GET", url: str = "https://t.test/api/x", **headers: str
) -> CapturedRequest:
    return CapturedRequest(rid, method, url, headers, "")


async def test_engine_spends_no_requests_without_something_to_compare() -> None:
    requests = {
        "public": _req("public"),
        "owner": _req("owner", Cookie="s=owner"),
        "query": _req("query", url="https://t.test/api/x?token=abc"),
    }
    transport = _Scripted(lambda _h: SentResponse(_json(200, {"a": "owner data"})), requests)
    result = await run_diff_replay(transport, ["public", "owner", "query"], ["anonymous", "owner"])
    verdicts = _verdicts(result)
    assert verdicts["public"] == "public"
    assert verdicts["query"] == "inconclusive"
    assert "not swapped" in result["targets"][2]["warning"]
    # One liveness replay for identity "owner"; for target "owner" only "anonymous" is
    # usable: two baselines and one probe. "public" and "query" send nothing.
    assert verdicts["owner"] == "same_data_without_login"
    assert len(transport.sent) == 4
    only_owner = await run_diff_replay(transport, ["owner"], ["owner"])
    assert _verdicts(only_owner)["owner"] == "skipped"
    assert len(transport.sent) == 5  # just the liveness replay, no baseline


async def test_engine_survives_transport_errors_and_strips_accept_encoding() -> None:
    def reply(headers: dict[str, str]) -> SentResponse:
        assert "Accept-Encoding" not in headers
        if headers.get("Cookie") == "s=other":
            raise ConnectionError("reset")
        return SentResponse(_json(200, {"email": "owner@t.test"}))

    requests = {
        "owner": _req("owner", Cookie="s=owner", **{"Accept-Encoding": "gzip"}),
        "other": _req("other", Cookie="s=other"),
    }
    transport = _Scripted(reply, requests)
    result = await run_diff_replay(transport, ["boom", "owner"], ["other", "anonymous"])
    targets = {t["request_id"]: t for t in result["targets"]}
    assert "caido went away" in targets["boom"]["note"]
    identities = {i["identity"]: i for i in result["identities"]}
    assert identities["req:other"]["usable"] is False
    assert "reset" in identities["req:other"]["note"]
    assert targets["owner"]["verdict"] == "same_data_without_login"


async def test_post_identity_is_not_replayed_without_the_unsafe_flag() -> None:
    requests = {
        "owner": _req("owner", Cookie="s=owner"),
        "login": _req("login", "POST", Cookie="s=other"),
    }
    transport = _Scripted(lambda _h: SentResponse(_json(200, {"email": "owner@t.test"})), requests)
    result = await run_diff_replay(transport, ["owner"], ["login"])
    identity = result["identities"][0]
    assert identity["usable"] is True
    assert "session not checked" in identity["note"]
    assert len(transport.sent) == 3  # two baselines, one probe; no POST liveness replay


async def test_unsafe_replays_go_through_the_repeat_request_check(
    shop: ShopTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class Guard:
        async def check(self, _ctx: Any, tool_name: str, args: dict[str, Any]) -> str | None:
            calls.append((tool_name, args))
            return "Blocked by the action check."

    monkeypatch.setattr(dr_tools, "CaidoTransport", lambda _client: shop)
    ctx = _tool_ctx(caido_client=object(), coordinator=SimpleNamespace(action_approvals=Guard()))
    args = {"request_ids": ["refund"], "identities": ["me-alice"], "include_unsafe_methods": True}
    result = json.loads(
        cast("str", await dr_tools.diff_replay.on_invoke_tool(ctx, json.dumps(args)))
    )

    assert calls, "the action check was never consulted"
    assert {name for name, _ in calls} == {"repeat_request"}
    assert calls[0][1]["as_identity"] == "owner"
    assert calls[0][1]["host"] == "127.0.0.1"
    assert "blocked" in result["targets"][0]["note"]
    assert not any(method == "POST" for method, _ in shop.sent)


def test_parse_response_decodes_chunked_and_gzip_bodies() -> None:
    chunked = (
        b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{"a"\r\n4\r\n: 1}\r\n0\r\n\r\n'
    )
    parsed = parse_response(chunked)
    assert parsed is not None
    assert parsed.body == '{"a": 1}'
    zipped = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gzip.compress(b'{"b": 2}')
    parsed = parse_response(zipped)
    assert parsed is not None
    assert parsed.body == '{"b": 2}'
