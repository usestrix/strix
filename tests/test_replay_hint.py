"""The reminder of a replay tool when an agent closes a surface as safe."""

from __future__ import annotations

import asyncio
import base64
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.tools.coverage import replay_hint
from strix.tools.coverage.tools import (
    get_coverage_entries,
    hydrate_coverage_from_disk,
    record_coverage,
    update_coverage,
)
from strix.tools.proxy.history_store import HistoryStore
from tests.proxy_fakes import StoreBackend


if TYPE_CHECKING:
    from collections.abc import Iterator

    from strix.tools.proxy.backend import RawRequest


def _jwt(**claims: Any) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"e30.{payload}.sig"


def _row(
    request_id: int,
    path: str,
    query: str = "",
    user: str = "",
    cookie: str = "",
    host: str = "shop.test",
    port: int = 443,
    **more: Any,
) -> dict[str, Any]:
    target = f"{path}?{query}" if query else path
    auth = f"Authorization: Bearer {user}\r\n" if user else ""
    auth += f"Cookie: {cookie}\r\n" if cookie else ""
    raw = f"GET {target} HTTP/1.1\r\nHost: {host}\r\n{auth}\r\n"
    return {"id": request_id, "raw": raw, "host": host, "port": port, **more}


class _Requests(StoreBackend):
    """A real history that notes each search and can be slow."""

    def __init__(self, rows: list[Any]) -> None:
        super().__init__(Path(tempfile.mkdtemp()))
        self.queries: list[str] = []
        self.delay = 0.0
        self.finished = 0
        for row in reversed(rows):  # the first one is the newest
            wanted = {name: value for name, value in row.items() if name != "id"}
            made = self.add(**wanted)
            with HistoryStore(self.path) as store:
                store._db.execute("UPDATE exchanges SET id = ? WHERE id = ?", (row["id"], made))

    async def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        assert first >= 20
        self.queries.append(filter_)
        await asyncio.sleep(self.delay)
        with HistoryStore(self.path) as store:
            found = store.list_raw_requests(filter_, first=first)
        self.finished += 1
        return found


@pytest.fixture(autouse=True)
def _fresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    hydrate_coverage_from_disk(tmp_path)
    monkeypatch.setattr(replay_hint, "get_authz_matrix", list)
    monkeypatch.setattr(replay_hint, "get_anomalies", list)
    replay_hint._hinted.clear()
    yield
    replay_hint._hinted.clear()


ORDERS = [
    _row(10, "/api/orders/7", user="tok-alice"),
    _row(11, "/api/profile", user="tok-bob"),
    _row(12, "/search", query="q=shoe"),
]


async def _close(
    requests: _Requests | None,
    *,
    surface: str = "GET /api/orders/{id}",
    risk_area: str = "IDOR / object-level authorization",
    outcome: str = "no_issue_found",
    tools: tuple[str, ...] = ("diff_replay", "probe_anomalies"),
    agent_id: str = "agent-1",
) -> dict[str, Any]:
    client = requests
    arguments = json.dumps(
        {"surface": surface, "risk_area": risk_area, "outcome": outcome, "evidence": "Tested."}
    )
    ctx = ToolContext(
        {"proxy": client, "agent_id": agent_id},
        tool_name="record_coverage",
        tool_call_id="c1",
        tool_arguments=arguments,
        agent=SimpleNamespace(tools=[SimpleNamespace(name=name) for name in tools]),  # type: ignore[arg-type]
    )
    result: dict[str, Any] = json.loads(await record_coverage.on_invoke_tool(ctx, arguments))
    assert result["success"] is True
    return result


async def test_closing_an_authorization_row_names_the_two_requests() -> None:
    hint = (await _close(_Requests(ORDERS)))["hint"]

    assert "request_ids=['10']" in hint
    assert "identities=['11', 'anonymous']" in hint
    assert "tok-alice" not in hint
    assert "tok-bob" not in hint


async def test_closing_an_injection_row_names_a_request_with_parameters() -> None:
    requests = _Requests(ORDERS)

    hint = (await _close(requests, surface="GET /search?q=", risk_area="SQL injection"))["hint"]

    assert "probe_anomalies(request_id='12')" in hint


@pytest.mark.parametrize(
    "overrides",
    [
        {"outcome": "needs_follow_up"},
        {"outcome": "not_applicable"},
        {"outcome": "reported"},
        {"risk_area": "SSRF"},
        {"risk_area": "prompt injection", "surface": "GET /search"},
        {"surface": "admin dashboard"},
        {"surface": "GET /api/unknown/{id}"},
        {"surface": "POST /api/orders/{id}"},
        {"surface": "GET /api/orders/{id}/invoice"},
        {"surface": "GET /api/order"},
        {"surface": "GET /{id}"},
        {"surface": "GET /"},
        {"surface": "GET /api/profile", "risk_area": "SQL injection"},
        {"surface": "search form (term/search)", "risk_area": "SQL injection"},
        {"tools": ("probe_anomalies",)},
    ],
)
async def test_no_hint_when_the_tool_does_not_fit(overrides: dict[str, Any]) -> None:
    assert "hint" not in await _close(_Requests(ORDERS), **overrides)


async def test_no_hint_without_a_second_identity_or_an_object() -> None:
    only_alice = [ORDERS[0], _row(13, "/api/profile", user="tok-alice")]
    assert "hint" not in await _close(_Requests(only_alice))
    # A request without a login is neither the owner nor another user.
    assert "hint" not in await _close(
        _Requests([ORDERS[0], _row(15, "/api/profile")]), surface="GET /api/orders/{no}"
    )
    assert "hint" not in await _close(
        _Requests([_row(16, "/api/orders/7"), ORDERS[1]]), surface="GET /api/orders/{key}"
    )
    listing = [_row(14, "/api/orders", user="tok-alice"), ORDERS[1]]
    assert "hint" not in await _close(_Requests(listing), surface="GET /api/orders")


@pytest.mark.parametrize(
    "surface",
    [
        "GET /api/orders/:id",
        "/api/orders/<id>",
        "GET /api/orders/42",
        "GET /orders/{id}",
        "Order details (/api/orders/*)",
        "GET https://shop.test/api/orders/{id}",
    ],
)
async def test_every_way_to_write_the_path_finds_its_requests(surface: str) -> None:
    assert "request_ids=['10']" in (await _close(_Requests(ORDERS), surface=surface))["hint"]


@pytest.mark.parametrize(
    ("first", "second", "different"),
    [
        ({"user": _jwt(sub="1", iat=1)}, {"user": _jwt(sub="1", iat=2)}, False),
        ({"user": _jwt(sub="1", iat=1)}, {"user": _jwt(sub="2", iat=1)}, True),
        ({"cookie": "session=a; _ga=1"}, {"cookie": "session=a; _ga=2; csrf_token=x"}, False),
        ({"cookie": "session=a"}, {"cookie": "session=b"}, True),
        ({"cookie": "session=a"}, {"cookie": "_ga=2"}, False),
    ],
)
async def test_only_another_user_counts_as_another_identity(
    first: dict[str, Any], second: dict[str, Any], different: bool
) -> None:
    rows = [_row(20, "/api/orders/7", **first), _row(21, "/api/profile", **second)]

    assert ("hint" in await _close(_Requests(rows))) is different


@pytest.mark.parametrize(
    "elsewhere",
    [
        _row(30, "/api/orders/8", user="tok-bob", host="other.test"),
        _row(30, "/api/orders/8", user="tok-bob", port=8443),
        _row(30, "/api/profile", user="tok-bob", host="other.test"),
        _row(30, "/api/profile", user="tok-bob", port=8443),
    ],
)
async def test_credentials_of_another_server_are_never_suggested(elsewhere: dict[str, Any]) -> None:
    assert "hint" not in await _close(_Requests([ORDERS[0], elsewhere]))


async def test_an_injection_hint_never_guesses_between_two_servers() -> None:
    rows = [ORDERS[2], _row(31, "/search", query="q=1", host="other.test")]

    assert "hint" not in await _close(
        _Requests(rows), surface="GET /search", risk_area="SQL injection"
    )


async def test_no_second_lookup_while_one_hangs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(replay_hint, "_WAIT_SECONDS", 0.01)
    requests = _Requests(ORDERS)
    requests.delay = 1  # longer than two calls take on a busy computer

    await _close(requests)
    await _close(requests, surface="GET /search", risk_area="SQL injection")

    assert len(requests.queries) == 1
    assert "took longer" in caplog.text
    await asyncio.gather(*replay_hint._running)


async def test_no_hint_when_the_surface_was_already_replayed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    done = [{"url": "https://shop.test/api/orders/7"}]
    monkeypatch.setattr(replay_hint, "get_authz_matrix", lambda: done)
    assert "hint" not in await _close(_Requests(ORDERS))
    probed = [{"url": "https://shop.test/search?q=shoe"}]
    monkeypatch.setattr(replay_hint, "get_anomalies", lambda: probed)
    assert "hint" not in await _close(
        _Requests(ORDERS), surface="GET /search", risk_area="SQL injection"
    )


@pytest.mark.parametrize("verdict", ["enforced", "scoped_to_caller", "inconclusive"])
@pytest.mark.parametrize(
    ("identities", "hinted"), [(["anonymous"], True), (["bob", "anonymous"], False)]
)
async def test_a_check_without_a_second_user_does_not_count_as_tested(
    monkeypatch: pytest.MonkeyPatch, identities: list[str], hinted: bool, verdict: str
) -> None:
    entry = {
        "url": "https://shop.test/api/orders/7",
        "verdict": verdict,
        "results": [{"identity": name, "access": "denied"} for name in identities],
    }
    monkeypatch.setattr(replay_hint, "get_authz_matrix", lambda: [entry])
    assert ("hint" in await _close(_Requests(ORDERS))) is hinted


@pytest.mark.parametrize(
    ("surface", "risk_area", "outcome", "asked"),
    [
        ("PUT /api/items/:id (description)", "Stored XSS", "no_issue_found", True),
        ("PUT /api/items/{id} and POST /api/notes", "Persistent XSS", "ruled_out", True),
        ("https://shop.test/x PATCH /api/items/7", "second-order SQLi", "no_issue_found", True),
        ("GET /api/items/:id", "Stored XSS", "no_issue_found", False),
        ("PUT /api/items/:id", "Stored XSS", "reported", False),
        ("PUT /api/items/:id", "Stored XSS", "needs_follow_up", False),
        ("POST /api/notes", "XSS (stored)", "no_issue_found", True),
        ("POST /upload", "XXE", "no_issue_found", False),
        ("POST /api/users", "password stored in plaintext", "no_issue_found", False),
        ("POST /login", "persistent session", "no_issue_found", False),
        ("PUT the comment field", "Stored XSS", "no_issue_found", False),
    ],
)
async def test_a_stored_payload_raises_the_question_who_may_write(
    surface: str, risk_area: str, outcome: str, asked: bool
) -> None:
    result = await _close(None, surface=surface, risk_area=risk_area, outcome=outcome)
    assert ("Did a write here succeed?" in result.get("hint", "")) is asked


async def test_the_question_who_may_write_comes_once_per_agent_and_surface() -> None:
    async def asked(surface: str, risk_area: str = "Stored XSS", agent_id: str = "a") -> bool:
        return "hint" in await _close(None, surface=surface, risk_area=risk_area, agent_id=agent_id)

    assert await asked("PUT /api/items/:id")
    assert not await asked("PUT /api/items/{item}", "Stored XSS in the title")
    assert await asked("POST /api/notes")
    assert await asked("PUT /api/items/7", agent_id="b")


@pytest.mark.parametrize(
    ("tested", "asked"),
    [("PATCH /api/items/{id}", False), ("GET /api/items/{id}", True), ("PUT /api/other", True)],
)
async def test_a_write_whose_authorization_was_tested_raises_no_question(
    tested: str, asked: bool
) -> None:
    await _close(None, surface=tested, risk_area="IDOR", outcome="reported")
    assert (
        "hint" in await _close(None, surface="PUT /api/items/:id", risk_area="Stored XSS")
    ) is asked


async def test_the_hint_comes_once_per_agent() -> None:
    assert "hint" in await _close(_Requests(ORDERS))
    assert "hint" not in await _close(_Requests(ORDERS), surface="GET /api/orders/7")
    assert "hint" in await _close(
        _Requests(ORDERS), surface="GET /api/orders/{order}", agent_id="agent-2"
    )


async def test_each_tool_is_hinted_and_a_miss_does_not_use_it_up() -> None:
    assert "hint" not in await _close(_Requests(ORDERS), surface="GET /api/unknown/1")
    assert "diff_replay" in (await _close(_Requests(ORDERS)))["hint"]
    injection = await _close(_Requests(ORDERS), surface="GET /search", risk_area="SQL injection")
    assert "probe_anomalies" in injection["hint"]


@pytest.mark.parametrize(
    ("risk_area", "tool"),
    [
        ("BOLA", "diff_replay"),
        ("BFLA", "diff_replay"),
        ("broken access control", "diff_replay"),
        ("privilege escalation", "diff_replay"),
        ("cross-tenant read", "diff_replay"),
        ("SQLi", "probe_anomalies"),
        ("SSTI", "probe_anomalies"),
        ("command injection", "probe_anomalies"),
    ],
)
async def test_the_usual_names_of_a_risk_are_recognized(risk_area: str, tool: str) -> None:
    rows = [_row(10, "/api/orders/7", query="view=full", user="tok-alice"), ORDERS[1]]

    assert (await _close(_Requests(rows), risk_area=risk_area))["hint"].startswith(tool)


async def test_only_answered_reads_are_looked_up_and_the_second_time_by_host() -> None:
    requests = _Requests(ORDERS)

    await _close(requests)

    answered = "method=GET status>=200 status<300 "
    assert requests.queries == [
        answered + 'path:"/api/orders"',
        answered + 'host="shop.test"',
    ]


async def test_writes_and_refused_reads_are_no_candidates() -> None:
    refused = _row(10, "/api/orders/7", user="tok-alice", response="HTTP/1.1 403 No\r\n\r\n")
    assert "hint" not in await _close(_Requests([refused, ORDERS[1]]))
    written = {**ORDERS[0], "raw": ORDERS[0]["raw"].replace("GET", "POST", 1)}
    assert "hint" not in await _close(
        _Requests([written, ORDERS[1]]), surface="GET /api/orders/{no}"
    )


async def test_the_surface_cannot_change_the_filter() -> None:
    requests = _Requests(ORDERS)

    await _close(requests, surface='GET /api/orders" OR host:"x')

    assert 'path:"/api/orders"' in requests.queries[0]
    assert " OR " not in requests.queries[0]


async def test_a_full_url_limits_the_lookup_to_its_host() -> None:
    requests = _Requests(ORDERS)

    await _close(requests, surface="GET https://shop.test:443/api/orders/{id}")

    assert 'host="shop.test"' in requests.queries[0]


async def test_a_broken_or_missing_proxy_only_costs_the_hint() -> None:
    assert "hint" not in await _close(None)
    broken = _Requests([])
    broken.path = broken.path.parent  # a folder is no history
    assert "hint" not in await _close(broken, surface="GET /api/x")
    assert [entry["outcome"] for entry in get_coverage_entries()] == ["no_issue_found"] * 2


async def test_a_slow_lookup_is_not_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(replay_hint, "_WAIT_SECONDS", 0.01)
    requests = _Requests(ORDERS)
    requests.delay = 0.05

    assert "hint" not in await _close(requests)
    await asyncio.gather(*replay_hint._running)
    assert requests.finished == 2


async def test_moving_a_row_to_safe_hints_too() -> None:
    opened = await _close(_Requests(ORDERS), outcome="needs_follow_up")
    arguments = json.dumps(
        {"entry_id": opened["entry_id"], "outcome": "ruled_out", "evidence": "403 for others."}
    )
    ctx = ToolContext(
        {"proxy": _Requests(ORDERS), "agent_id": "agent-1"},
        tool_name="update_coverage",
        tool_call_id="c2",
        tool_arguments=arguments,
        agent=SimpleNamespace(tools=[SimpleNamespace(name="diff_replay")]),  # type: ignore[arg-type]
    )

    result = json.loads(await update_coverage.on_invoke_tool(ctx, arguments))

    assert "diff_replay(request_ids=['10']" in result["hint"]
