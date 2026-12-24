"""Tests for probe_anomalies: input points, mutations, scoring, engine, tool."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from benchmarks.bench_shop.app import make_server
from strix.agents import factory
from strix.core.anomaly import (
    DUPLICATE_MARKER,
    Baseline,
    Mutation,
    Point,
    apply,
    error_signatures,
    injection_points,
    mutations,
    score,
)
from strix.core.http_diff import HttpResponse
from strix.core.replay import CapturedRequest, SentResponse
from strix.report.state import ReportState
from strix.tools.coverage.tools import get_coverage_entries, hydrate_coverage_from_disk
from strix.tools.probe_anomalies import tools as pa_tools
from strix.tools.probe_anomalies.engine import run_probe_anomalies


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _json(status: int, payload: Any) -> HttpResponse:
    return HttpResponse(status, {"Content-Type": "application/json"}, json.dumps(payload))


WIDE_ALICE = "".join(chr(ord(c) + 0xFEE0) for c in "alice")


def _names(signals: list[Any]) -> set[str]:
    return {s.name for s in signals}


# -- input points and mutations ---------------------------------------------------


def test_injection_points_rank_and_skip_credentials() -> None:
    points = injection_points(
        "https://t.test/api/users/42/orders?page=2&access_token=x&q=shoe",
        {"Content-Type": "application/json"},
        json.dumps({"note": "hi", "items": [{"price": 5}], "csrf_token": "t"}),
    )
    labels = [p.label for p in points]
    assert "query:access_token" not in labels
    assert "json:$.csrf_token" not in labels
    assert labels[:2] == ["query:page", "query:q"]  # interesting names first
    assert "path[3]" in labels
    assert {"json:$.note", "json:$.items[0].price"} <= set(labels)

    only = injection_points("https://t.test/x?a=1&b=2", {}, "", {"b"})
    assert [p.label for p in only] == ["query:b"]

    form = injection_points(
        "https://t.test/x", {"Content-Type": "application/x-www-form-urlencoded"}, "name=a&pw=b"
    )
    assert [p.label for p in form] == ["form:name", "form:pw"]


def test_apply_changes_exactly_one_input() -> None:
    url = "https://t.test/api/items/7?role=customer&page=1"
    role = Point("query", "role", "customer")
    dup = apply(url, "", role, Mutation("structure", "duplicate", "X", duplicate=True))
    assert dup.url.endswith("?role=customer&role=X&page=1")
    omit = apply(url, "", role, Mutation("structure", "omit", omit=True))
    assert omit.url.endswith("?page=1")
    path = apply(url, "", Point("path", "3", "7"), Mutation("syntax", "quote", "7'"))
    assert "/api/items/7%27" in path.url or "/api/items/7'" in path.url

    body = json.dumps({"items": [{"price": 5, "qty": 1}]})
    point = Point("json", "$.items[0].price", 5, ("items", 0, "price"))
    changed = json.loads(apply(url, body, point, Mutation("boundary", "negative", -1)).body)
    assert changed == {"items": [{"price": -1, "qty": 1}]}
    gone = json.loads(apply(url, body, point, Mutation("structure", "omit", omit=True)).body)
    assert gone == {"items": [{"qty": 1}]}
    assert json.loads(body) == {"items": [{"price": 5, "qty": 1}]}  # input untouched

    odd = b"name=M\xfcller&b=2".decode("utf-8", "surrogateescape")
    kept = apply("https://t.test/x", odd, Point("form", "b", "2"), Mutation("syntax", "quote", "3"))
    assert kept.body == "name=M%FCller&b=3"

    form = apply(
        "https://t.test/x", "a=1&b=2", Point("form", "b", "2"), Mutation("syntax", "quote", "2'")
    )
    assert form.body == "a=1&b=2%27"


def test_mutations_are_fixed_and_filterable() -> None:
    query = mutations(Point("query", "q", "shoe"))
    assert [m.key for m in query[:4]] == ["quote", "template_curly", "type_flip", "duplicate"]
    assert mutations(Point("query", "q", "shoe")) == query
    path = {m.key for m in mutations(Point("path", "3", "7"))}
    assert not path & {"negative", "zero", "long_string", "type_flip", "omit", "duplicate"}
    only_template = mutations(Point("json", "$.a", "x"), {"template"})
    assert {m.family for m in only_template} == {"template"}
    assert any(m.key == "fullwidth" for m in mutations(Point("json", "$.u", "alice")))


# -- scoring ------------------------------------------------------------------------


_OK = Baseline.of([_json(200, {"items": [], "total": 10})] * 3)
_Q = Point("query", "q", "shoe")
_QUOTE = Mutation("syntax", "quote", "shoe'")
_CURLY = Mutation("template", "template_curly", "{{7*191}}")


@pytest.mark.parametrize(
    ("mutation", "response", "expected"),
    [
        (_QUOTE, _json(500, {"error": "boom"}), {"server_error"}),
        (
            _QUOTE,
            _json(500, {"error": "OperationalError: unrecognized token"}),
            {"server_error", "error_signature"},
        ),
        (_QUOTE, _json(400, {"error": 'near "x": syntax error'}), {"error_signature"}),
        (
            Mutation("type", "type_flip", 0),
            _json(400, {"error": "Traceback (most recent call last): ..."}),
            {"verbose_validation"},
        ),
        (Mutation("type", "type_flip", 0), _json(400, {"error": "bad input"}), set()),
        (Mutation("boundary", "zero", 0), _json(422, {"error": "must be positive"}), set()),
        (_QUOTE, _json(400, {"error": "invalid"}), set()),
        (_CURLY, _json(200, {"items": [], "total": 1337}), {"template_evaluated"}),
        (_CURLY, _json(200, {"echo": "{{7*191}} 1337"}), {"shape_change"}),
        (_QUOTE, _json(200, {"items": [], "total": 10}), set()),
        (_QUOTE, _json(200, {"rows": [1]}), {"shape_change"}),
    ],
)
def test_score(mutation: Mutation, response: HttpResponse, expected: set[str]) -> None:
    assert _names(score(_OK, _Q, mutation, response)) == expected


def test_score_logic_signals() -> None:
    role = Point("query", "role", "customer")
    dup = Mutation("structure", "duplicate", DUPLICATE_MARKER, duplicate=True)
    base = Baseline.of([_json(200, {"role": "customer"})] * 3)
    assert _names(score(base, role, dup, _json(200, {"role": DUPLICATE_MARKER}))) == {
        "duplicate_last_wins"
    }
    assert _names(score(base, role, dup, _json(200, {"role": "customer"}))) == set()

    name = Point("json", "$.username", "alice")
    wide = Mutation("encoding", "fullwidth", WIDE_ALICE)
    base = Baseline.of([_json(409, {"error": "username taken"})] * 3)
    folded = score(base, name, wide, _json(201, {"user": {"username": "alice"}}))
    assert "normalized_echo" in _names(folded)
    kept = score(base, name, wide, _json(201, {"username": WIDE_ALICE}))
    assert "normalized_echo" not in _names(kept)

    price = Point("json", "$.items[0].price", 120)
    base = Baseline.of([_json(201, {"order_id": 5, "total": 120})] * 3)
    neg = Mutation("boundary", "negative", -1)
    assert _names(score(base, price, neg, _json(201, {"order_id": 6, "total": -1}))) == {
        "negative_accepted"
    }
    assert _names(score(base, price, neg, _json(201, {"order_id": 6, "total": 0}))) == set()


def test_baseline_noise_is_not_an_anomaly() -> None:
    # A page that always shows "Exception" text and sometimes 503s.
    noisy = Baseline.of(
        [_json(200, {"log": "NullPointerException"}), _json(503, {}), _json(200, {"log": "x"})]
    )
    reply = _json(503, {"log": "NullPointerException"})
    assert _names(score(noisy, _Q, _QUOTE, reply)) == set()
    assert error_signatures("SQLSTATE[42000]: Syntax error") == {"database"}
    assert error_signatures("jinja2.exceptions.TemplateSyntaxError") == {"template"}


# -- engine against bench_shop ------------------------------------------------------


class ShopTransport:
    def __init__(self, base: str) -> None:
        self.base = base
        self.captured: dict[str, CapturedRequest] = {}
        self.sent: list[tuple[str, str, str]] = []

    def capture(self, rid: str, token: str, method: str, path: str, body: str = "") -> None:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.captured[rid] = CapturedRequest(rid, method, self.base + path, headers, body)

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        return self.captured.get(request_id)

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        self.sent.append((method, url, body))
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
    bob = _login(base, "bob")
    transport.capture("search", bob, "GET", "/api/products/search?q=Key")
    transport.capture("sort", bob, "GET", "/api/products?sort=name")
    transport.capture("orders", bob, "GET", "/api/orders?user=2")
    transport.capture("product", bob, "GET", "/api/products/1")
    transport.capture("invoice", bob, "GET", "/api/invoices/22")
    transport.capture("profile", bob, "POST", "/api/profile?role=customer")
    transport.capture(
        "register", "", "POST", "/api/register", json.dumps({"username": "alice", "password": "pw"})
    )
    transport.capture(
        "checkout",
        bob,
        "POST",
        "/api/cart/checkout",
        json.dumps({"items": [{"product_id": 1, "price": 120, "qty": 1}]}),
    )
    try:
        yield transport
    finally:
        server.shutdown()
        server.server_close()


def _confirmed(result: dict[str, Any]) -> set[str]:
    return {s["signal"] for a in result["anomalies"] if a.get("confirmed") for s in a["signals"]}


def _high(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [a for a in result["anomalies"] if a["tier"] == "high"]


async def test_sql_injection_seed_is_found_and_confirmed(shop: ShopTransport) -> None:
    result = await run_probe_anomalies(shop, "search")
    assert result["status"] == "done"
    assert {"server_error", "error_signature"} <= _confirmed(result)
    top = result["anomalies"][0]
    assert top["point"] == "query:q"
    assert top["confirmed"] is True
    assert result["requests_sent"] <= 60


@pytest.mark.parametrize("request_id", ["sort", "orders", "product", "invoice"])
async def test_decoys_stay_quiet(shop: ShopTransport, request_id: str) -> None:
    # BD-06 allow-listed sort, BD-03 ignored ?user=, BD-02/BD-01 path ids.
    result = await run_probe_anomalies(shop, request_id)
    assert result["status"] == "done"
    assert _high(result) == [], result["anomalies"]


async def test_unsafe_requests_need_the_flag_and_approval(shop: ShopTransport) -> None:
    skipped = await run_probe_anomalies(shop, "profile")
    assert skipped["status"] == "skipped"
    assert all(method == "GET" for method, _, _ in shop.sent)

    asked: list[dict[str, Any]] = []

    async def approve(arguments: dict[str, Any]) -> str | None:
        asked.append(arguments)
        return None

    result = await run_probe_anomalies(
        shop, "profile", include_unsafe_methods=True, approve=approve
    )
    assert "duplicate_last_wins" in _confirmed(result)  # BS-06
    assert result["requests_sent"] <= 20
    assert len(asked) == result["requests_sent"]
    assert asked[0]["purpose"].startswith("probe_anomalies: ")

    async def refuse(_arguments: dict[str, Any]) -> str | None:
        return "not allowed"

    refused = await run_probe_anomalies(
        shop, "profile", include_unsafe_methods=True, approve=refuse
    )
    assert refused["status"] == "error"


async def test_logic_seeds_unicode_and_negative_price(shop: ShopTransport) -> None:
    register = await run_probe_anomalies(
        shop, "register", params=["username"], families=["encoding"], include_unsafe_methods=True
    )
    assert "normalized_echo" in _confirmed(register)  # BS-07

    checkout = await run_probe_anomalies(
        shop, "checkout", params=["price"], families=["boundary"], include_unsafe_methods=True
    )
    assert "negative_accepted" in _confirmed(checkout)  # BS-03


async def test_inputs_and_options_are_validated(shop: ShopTransport) -> None:
    assert (await run_probe_anomalies(shop, "missing"))["status"] == "skipped"
    bad = await run_probe_anomalies(shop, "search", families=["nonsense"])
    assert bad["status"] == "skipped"
    none = await run_probe_anomalies(shop, "search", params=["nope"])
    assert none["note"] == "no input points to probe"
    small = await run_probe_anomalies(shop, "search", max_requests=1)
    assert small["requests_sent"] == 8  # clamped to the minimum
    assert small["budget_exhausted"] is True


class _Scripted:
    """Answers the baseline normally, then ``after``."""

    def __init__(self, after: HttpResponse) -> None:
        self.after = after
        self.calls = 0

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        return CapturedRequest(request_id, "GET", "https://t.test/s?q=a&page=1", {}, "")

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        del method, url, headers, body
        self.calls += 1
        if self.calls <= 3:
            return SentResponse(_json(200, {"items": []}))
        return SentResponse(self.after)


async def test_rate_limit_and_waf_stop_the_run() -> None:
    limited = _Scripted(HttpResponse(429, {"Retry-After": "30"}, ""))
    result = await run_probe_anomalies(limited, "1")
    assert (result["status"], result["aborted"]) == ("aborted", "rate_limited")
    assert result["retry_after"] == "30"
    assert limited.calls == 4
    assert result["anomalies"] == []

    blocked = HttpResponse(403, {"Server": "cloudflare", "CF-RAY": "1"}, "Attention Required!")
    result = await run_probe_anomalies(_Scripted(blocked), "1")
    assert (result["aborted"], result["waf"]) == ("waf_blocking", "Cloudflare")


async def test_transport_errors_are_counted_not_fatal() -> None:
    class Broken(_Scripted):
        async def send(
            self, method: str, url: str, headers: dict[str, str], body: str
        ) -> SentResponse:
            del method, url, headers, body
            self.calls += 1
            if self.calls <= 3:
                return SentResponse(_json(200, {"items": []}))
            raise ConnectionError("reset")

    result = await run_probe_anomalies(Broken(_json(200, {})), "1")
    assert result["status"] == "done"
    assert result["send_errors"] > 0
    assert result["anomalies"] == []


# -- tool wrapper -------------------------------------------------------------------


@pytest.fixture
def stores(tmp_path: Path) -> Iterator[Path]:
    hydrate_coverage_from_disk(tmp_path)
    pa_tools.hydrate_anomalies(tmp_path)
    yield tmp_path
    pa_tools.hydrate_anomalies(None)


def _tool_ctx(**context: Any) -> ToolContext[Any]:
    return ToolContext(
        context={"agent_id": "agent-1", **context},
        tool_name="probe_anomalies",
        tool_call_id="call-1",
        tool_arguments="{}",
    )


async def test_tool_records_confirmed_anomalies_only(
    stores: Path, shop: ShopTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pa_tools, "ProxyTransport", lambda _client: shop)
    raw = await pa_tools.probe_anomalies.on_invoke_tool(
        _tool_ctx(proxy=object()), json.dumps({"request_id": "search"})
    )
    result = json.loads(cast("str", raw))
    assert result["success"] is True
    assert {"server_error", "error_signature"} <= set(result["guidance"])
    rows = get_coverage_entries()
    assert rows
    assert {r["outcome"] for r in rows} == {"needs_follow_up"}
    assert all("query:q" in r["risk_area"] for r in rows)
    saved = json.loads((stores / "anomalies.json").read_text())
    assert saved[0]["request_id"] == "search"

    # Decoys add nothing to the ledger; coverage off adds nothing either.
    before = len(get_coverage_entries())
    await pa_tools.probe_anomalies.on_invoke_tool(
        _tool_ctx(proxy=object()), json.dumps({"request_id": "sort"})
    )
    raw = await pa_tools.probe_anomalies.on_invoke_tool(
        _tool_ctx(proxy=object(), coverage_tools=False),
        json.dumps({"request_id": "search"}),
    )
    assert json.loads(cast("str", raw))["coverage_rows"] == []
    assert len(get_coverage_entries()) == before


def test_results_persist_and_survive_a_corrupt_file(stores: Path) -> None:
    pa_tools._store({"request_id": "1", "status": "done", "anomalies": []})
    pa_tools._store({"request_id": "2", "status": "skipped"})
    pa_tools.hydrate_anomalies(stores)
    assert [e["request_id"] for e in pa_tools.get_anomalies()] == ["1"]

    (stores / "anomalies.json").write_text("{nope", encoding="utf-8")
    pa_tools.hydrate_anomalies(stores)
    assert pa_tools.get_anomalies() == []
    assert (stores / "anomalies.json.corrupt").exists()


@pytest.mark.usefixtures("stores")
def test_report_state_writes_anomalies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    pa_tools._store({"request_id": "1", "status": "done", "anomalies": []})
    state = ReportState(run_name="anomaly-run")
    state.save_run_data(mark_complete=True)
    saved = json.loads((state.get_run_dir() / "anomalies.json").read_text())
    assert saved[0]["request_id"] == "1"


async def test_tool_without_a_proxy() -> None:
    raw = await pa_tools.probe_anomalies.on_invoke_tool(
        _tool_ctx(), json.dumps({"request_id": "1"})
    )
    assert json.loads(cast("str", raw))["success"] is False


def test_probe_anomalies_is_a_proxy_tool() -> None:
    for is_root in (True, False):
        on = {t.name for t in factory.build_strix_agent(is_root=is_root).tools}
        off = {t.name for t in factory.build_strix_agent(is_root=is_root, proxy_tools=False).tools}
        assert "probe_anomalies" in on
        assert "probe_anomalies" not in off


# -- review regressions ----------------------------------------------------------------


def test_json_keys_with_dots_and_empty_names_are_mutated_safely() -> None:
    body = json.dumps({"a.b": 1, "": "x", "c[0]": {"d": 2}})
    points = {p.label: p for p in injection_points("https://t.test/x", {}, body)}
    assert {"json:$.a.b", "json:$.", "json:$.c[0].d"} <= set(points)
    variant = apply("https://t.test/x", body, points["json:$.a.b"], Mutation("boundary", "zero", 0))
    assert json.loads(variant.body) == {"a.b": 0, "": "x", "c[0]": {"d": 2}}
    nested = apply("https://t.test/x", body, points["json:$.c[0].d"], Mutation("type", "null"))
    assert json.loads(nested.body)["c[0]"] == {"d": None}


def test_path_mutations_are_url_encoded() -> None:
    point = Point("path", "3", "7")
    erb = apply(
        "https://t.test/api/items/7", "", point, Mutation("template", "erb", "<%= 7*191 %>")
    )
    assert erb.url == "https://t.test/api/items/%3C%25%3D%207%2A191%20%25%3E"
    null = next(m for m in mutations(point) if m.key == "null_byte")
    assert apply("https://t.test/api/items/7", "", point, null).url.endswith("/7%00")


def test_only_real_forms_are_treated_as_forms() -> None:
    xml = injection_points("https://t.test/x", {"Content-Type": "application/xml"}, '<a b="c"/>')
    assert xml == []
    assert injection_points("https://t.test/x", {}, '<a b="c"/>') == []
    assert injection_points("https://t.test/x", {}, "dGVzdA==") == []
    bare = injection_points("https://t.test/x", {}, "name=a&qty=2")
    assert [p.label for p in bare] == ["form:name", "form:qty"]


def test_credentials_nested_under_credential_names_are_skipped() -> None:
    body = json.dumps({"auth": {"value": "x"}, "session": {"id": 7}, "name": "y"})
    assert [p.label for p in injection_points("https://t.test/x", {}, body)] == ["json:$.name"]


def test_params_select_path_points_and_noop_mutations_are_dropped() -> None:
    url = "https://t.test/api/items/7?q=a"
    assert [p.label for p in injection_points(url, {}, "", {"path[3]"})] == ["path[3]"]
    flag = Point("json", "$.on", True, ("on",))  # noqa: FBT003 - a JSON boolean value
    assert "bool" not in {m.key for m in mutations(flag)}
    assert "null" not in {m.key for m in mutations(Point("json", "$.n", None, ("n",)))}


def test_logic_signal_false_positive_traps() -> None:
    role = Point("query", "role", "customer")
    dup = Mutation("structure", "duplicate", DUPLICATE_MARKER, duplicate=True)
    base = Baseline.of([_json(200, {"args": {"role": "customer"}})] * 3)
    echoed = _json(200, {"args": {"role": ["customer", DUPLICATE_MARKER]}})
    assert _names(score(base, role, dup, echoed)) <= {"shape_change"}

    short = Point("json", "$.n", "5", ("n",))
    base = Baseline.of([_json(200, {"items": ["5 items"]})] * 3)
    reply = _json(200, {"items": ["5 items"]})
    assert "normalized_echo" not in _names(
        score(base, short, Mutation("encoding", "fullwidth", "\uff15"), reply)
    )
    common = Point("json", "$.city", "Berlin", ("city",))
    base = Baseline.of([_json(200, {"city": "Berlin"})] * 3)
    wide = Mutation("encoding", "fullwidth", "Ｂｅｒｌｉｎ")  # noqa: RUF001 - the probe itself
    assert "normalized_echo" not in _names(
        score(base, common, wide, _json(200, {"city": "Berlin"}))
    )

    page = Point("query", "page", "1")
    base = Baseline.of([_json(200, {"page": 1, "items": []})] * 3)
    neg = Mutation("boundary", "negative", -1)
    assert "negative_accepted" not in _names(
        score(base, page, neg, _json(200, {"page": -1, "items": []}))
    )

    curly = Mutation("template", "template_curly", "{{7*191}}")
    assert "template_evaluated" not in _names(
        score(_OK, _Q, curly, _json(200, {"items": [], "total": 13370}))
    )


def test_signature_scan_stays_fast_on_huge_bodies() -> None:
    import time  # noqa: PLC0415 - only this test measures time

    body = "a at b " * 75_000  # ~512 KiB, one line
    started = time.perf_counter()
    score(_OK, _Q, _QUOTE, HttpResponse(200, {}, body))
    assert time.perf_counter() - started < 1.0


class _Sequence:
    """Replies from a list, then a default; the request has many parameters."""

    def __init__(self, replies: list[HttpResponse], default: HttpResponse, params: int = 1) -> None:
        self.replies = replies
        self.default = default
        self.query = "&".join(f"p{i}=v" for i in range(params))
        self.calls = 0

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        return CapturedRequest(request_id, "GET", f"https://t.test/s?{self.query}", {}, "")

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        del method, headers, body
        self.calls += 1
        if self.calls <= len(self.replies):
            return SentResponse(self.replies[self.calls - 1])
        if "%27" in url:  # every quote crashes the handler
            return SentResponse(_json(500, {"error": "OperationalError: syntax"}))
        return SentResponse(self.default)


async def test_blocks_on_later_baseline_replies_abort() -> None:
    ok = _json(200, {"items": []})
    transport = _Sequence([ok, HttpResponse(429, {"Retry-After": "5"}, "")], ok)
    result = await run_probe_anomalies(transport, "1")
    assert (result["status"], result["note"]) == (
        "aborted",
        "the baseline itself is blocked (rate_limited)",
    )


async def test_hits_are_confirmed_even_when_breadth_uses_the_budget() -> None:
    ok = _json(200, {"items": []})
    result = await run_probe_anomalies(_Sequence([], ok, params=30), "1", max_requests=20)
    assert result["budget_exhausted"] is True
    assert result["points_untested"]
    assert any(a.get("confirmed") for a in result["anomalies"])
    assert "send_errors" not in result  # running out of budget is not a send error


_EDGE = {"Server": "cloudflare", "CF-RAY": "1"}


class _BehindEdge:
    """An app behind Cloudflare: every reply carries the vendor's headers."""

    def __init__(self, refusal: HttpResponse, baseline: int = 200) -> None:
        self.refusal = refusal
        self.baseline = baseline

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        return CapturedRequest(request_id, "GET", "https://t.test/s?q=abc", {}, "")

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        del method, headers, body
        if url.endswith("?q=abc"):
            return SentResponse(HttpResponse(self.baseline, _EDGE, '{"items": []}'))
        return SentResponse(self.refusal)


async def test_a_block_page_stops_the_run_when_the_vendor_was_there_all_along() -> None:
    page = HttpResponse(403, _EDGE, "<title>Attention Required! | Cloudflare</title>")
    result = await run_probe_anomalies(_BehindEdge(page), "1")
    assert (result["aborted"], result["waf"]) == ("waf_blocking", "Cloudflare")


@pytest.mark.parametrize("status", [403, 406])
@pytest.mark.parametrize("headers", [_EDGE, {}])
async def test_unrecognized_refusals_are_counted_not_fatal(
    status: int, headers: dict[str, str]
) -> None:
    result = await run_probe_anomalies(_BehindEdge(HttpResponse(status, headers, "no")), "1")
    assert result["status"] == "done"
    assert result["refused_probes"] == result["mutations_tried"] > 0


async def test_a_refused_baseline_behind_a_waf_can_still_be_probed() -> None:
    refused = HttpResponse(403, _EDGE, "no")
    result = await run_probe_anomalies(_BehindEdge(refused, baseline=403), "1")
    assert result["status"] == "done"
    assert "refused_probes" not in result


@pytest.mark.usefixtures("stores")
async def test_the_tool_warns_that_refused_probes_are_no_negative_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _BehindEdge(HttpResponse(403, _EDGE, "no"))
    monkeypatch.setattr(pa_tools, "ProxyTransport", lambda _client: transport)
    raw = await pa_tools.probe_anomalies.on_invoke_tool(
        _tool_ctx(proxy=object()), json.dumps({"request_id": "1"})
    )
    guidance = json.loads(cast("str", raw))["guidance"]
    assert "negative result" in guidance["refused_probes"]
