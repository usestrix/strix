"""What the proxy tools tell an agent, on a real history."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any, cast, get_args

import pytest
from agents.tool_context import ToolContext

from strix.core import scope_policy, secrets_vault
from strix.core.scope_policy import ScopePolicy
from strix.core.secrets_vault import SecretVault
from strix.tools.proxy import tools
from strix.tools.proxy.backend import ProxyError, ReplayOutcome, SortBy, Target
from strix.tools.proxy.history_filter import describe_fields
from strix.tools.proxy.replay_transport import ProxyTransport
from strix.tools.proxy.tools import existing_request_ids
from tests.proxy_fakes import StoreBackend


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def backend(tmp_path: Path) -> StoreBackend:
    return StoreBackend(tmp_path)


@pytest.fixture
def _hard_scope() -> Iterator[None]:
    target = {"type": "web_application", "details": {"target_url": "https://shop.test"}}
    scope_policy.set_scan_scope(ScopePolicy.build([target], [], []))
    yield
    scope_policy.set_scan_scope(None)


async def _say(backend: Any, tool: Any, **arguments: Any) -> dict[str, Any]:
    encoded = json.dumps(arguments)
    ctx = ToolContext(
        {"proxy": backend}, tool_name=tool.name, tool_call_id="c1", tool_arguments=encoded
    )
    said = str(await tool.on_invoke_tool(ctx, encoded))
    said.encode()  # an agent's history is a UTF-8 file
    answer: dict[str, Any] = json.loads(said)
    return answer


_EVERY_TOOL = [
    (tools.list_requests, {}),
    (tools.view_request, {"request_id": "1"}),
    (tools.repeat_request, {"request_id": "1"}),
    (tools.target_health, {}),
    (tools.list_sitemap, {}),
    (tools.view_sitemap_entry, {"entry_id": "https://shop.test:443/"}),
    (tools.scope_rules, {"action": "list"}),
]


@pytest.mark.parametrize(("tool", "arguments"), _EVERY_TOOL)
async def test_without_a_proxy_each_tool_says_so(tool: Any, arguments: dict[str, Any]) -> None:
    answer = await _say(None, tool, **arguments)
    assert answer["success"] is False
    assert "proxy is not available" in answer["error"]


@pytest.mark.parametrize(("tool", "arguments"), _EVERY_TOOL)
async def test_a_failing_proxy_is_an_error_with_its_reason(
    tool: Any, arguments: dict[str, Any]
) -> None:
    class Broken:
        def __getattr__(self, name: str) -> Any:
            raise RuntimeError("the sandbox went away")

    answer = await _say(Broken(), tool, **arguments)
    assert answer["success"] is False
    assert "the sandbox went away" in answer["error"]


# --- list_requests ---


async def test_a_list_shows_what_an_agent_needs(backend: StoreBackend) -> None:
    backend.add("GET /api/users?id=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n")
    answer = await _say(backend, tools.list_requests)

    (entry,) = answer["entries"]
    assert entry["request"].pop("created_at")
    assert entry["response"].pop("created_at")
    assert entry["request"] == {
        "id": "1",
        "host": "shop.test",
        "port": 443,
        "method": "GET",
        "path": "/api/users",
        "query": "id=1",
        "is_tls": True,
    }
    assert entry["response"] == {"id": "1", "status_code": 200, "length": 24, "roundtrip_ms": 12}
    assert (answer["success"], answer["total_matches"]) == (True, 1)
    assert answer["page_info"]["has_next_page"] is False


async def test_pages_follow_each_other_in_every_order(backend: StoreBackend) -> None:
    for number in range(7):
        backend.add(f"GET /{number % 3} HTTP/1.1\r\n\r\n", f"HTTP/1.1 20{number % 2} OK\r\n\r\n")
    for sort_by in get_args(SortBy):
        seen: list[str] = []
        after = None
        while True:
            answer = await _say(backend, tools.list_requests, first=3, after=after, sort_by=sort_by)
            assert answer["total_matches"] == 7
            seen += [entry["request"]["id"] for entry in answer["entries"]]
            if not answer["page_info"]["has_next_page"]:
                break
            after = answer["page_info"]["end_cursor"]
        assert sorted(seen) == list("1234567"), sort_by


async def test_a_search_finds_what_it_describes(backend: StoreBackend) -> None:
    backend.add("GET /login HTTP/1.1\r\n\r\n")
    backend.add("GET /admin HTTP/1.1\r\n\r\n", "HTTP/1.1 403 No\r\n\r\nforbidden zone")
    backend.add("GET /slow HTTP/1.1\r\n\r\n", None, error="timed out")

    async def ids(search: str) -> list[str]:
        answer = await _say(backend, tools.list_requests, search=search)
        return [entry["request"]["id"] for entry in answer["entries"]]

    assert await ids("path:ADMIN") == ["2"]
    assert await ids("status>=400 OR -status:*") == ["3", "2"]
    assert await ids('"forbidden zone" host=shop.test') == ["2"]
    assert await ids("time>=-5m -path=/slow") == ["2", "1"]
    assert await ids("null") == ["3", "2", "1"]


@pytest.mark.parametrize(
    ("search", "help_"),
    [
        ("statuss=200", "Try: status=200"),
        ('req.host.eq:"shop.test"', "There is no field"),
        ("(host=a", "lacks a"),
        ("status=abc", "status"),
        ("path~[", "Invalid regular expression"),
    ],
)
async def test_a_filter_that_cannot_be_read_says_how_to_write_it(
    backend: StoreBackend, search: str, help_: str
) -> None:
    answer = await _say(backend, tools.list_requests, search=search)
    assert answer["success"] is False
    assert help_ in answer["error"]


async def test_an_argument_that_does_not_exist_is_no_empty_filter(backend: StoreBackend) -> None:
    answer = await _say(backend, tools.list_requests, old_filter="path=/nothing")
    assert answer["success"] is False
    assert "no argument 'old_filter'" in answer["error"]
    assert "search" in answer["error"]


def test_the_tool_explains_every_field_of_the_language() -> None:
    explained = tools.list_requests.description
    assert [name for name in describe_fields() if f"``{name}``" not in explained] == []


async def test_a_named_filter_narrows_list_and_sitemap(backend: StoreBackend) -> None:
    backend.add()
    backend.add(host="cdn.test")
    made = await _say(
        backend, tools.scope_rules, action="create", scope_name="shop", allowlist=["shop.*"]
    )
    number = made["scope"]["id"]
    assert made["scope"] == {"id": number, "name": "shop", "allowlist": ["shop.*"], "denylist": []}

    listed = await _say(backend, tools.list_requests, scope_id=number)
    assert [entry["request"]["host"] for entry in listed["entries"]] == ["shop.test"]
    tree = await _say(backend, tools.list_sitemap, scope_id=number)
    assert [entry["label"] for entry in tree["entries"]] == ["https://shop.test:443"]
    wrong = await _say(backend, tools.list_requests, scope_id="99")
    assert "no scope 99" in wrong["error"]


# --- view_request ---


async def test_a_message_can_be_read_searched_and_paged(backend: StoreBackend) -> None:
    lines = "\n".join(f"line {number}" for number in range(100))
    backend.add(response=f"HTTP/1.1 200 OK\r\n\r\n{lines}", error="cut at 1 MiB")

    page = await _say(backend, tools.view_request, request_id="1", part="response", page=2)
    assert page["content"].startswith("line 48\n")
    assert (page["total_lines"], page["has_more"], page["note"]) == (102, True, "cut at 1 MiB")
    found = await _say(
        backend, tools.view_request, request_id="1", part="response", search_pattern="line 9[12]"
    )
    assert [hit["match"] for hit in found["hits"]] == ["line 91", "line 92"]
    wrong = await _say(backend, tools.view_request, request_id="1", search_pattern="[")
    assert "Invalid regex" in wrong["error"]


async def test_what_is_not_there_is_said(backend: StoreBackend) -> None:
    backend.add(response=None, error="connection refused")
    unanswered = await _say(backend, tools.view_request, request_id="1", part="response")
    assert unanswered["success"] is False
    assert "connection refused" in unanswered["error"]
    for request_id in ("404", "abc", "99999999999999999999999"):
        missing = await _say(backend, tools.view_request, request_id=request_id)
        assert missing["success"] is False


async def test_bytes_that_are_no_text_can_be_shown(backend: StoreBackend) -> None:
    backend.add(b"POST /\xff HTTP/1.1\r\nX-\xfe: 1\r\n\r\n\x80\x81", b"HTTP/1.1 200 OK\r\n\r\n\xff")
    for part in ("request", "response"):
        assert (await _say(backend, tools.view_request, request_id="1", part=part))["success"]
    assert (await _say(backend, tools.repeat_request, request_id="1"))["success"]
    assert backend.sent[0][0] == b"POST /\xff HTTP/1.1\r\nX-\xfe: 1\r\n\r\n\x80\x81"
    entry = await _say(backend, tools.view_sitemap_entry, entry_id="https://shop.test:443/")
    assert entry["success"]


# --- repeat_request ---


async def test_a_replay_shows_the_answer_and_its_own_id(backend: StoreBackend) -> None:
    backend.add("POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 1\r\n\r\nx")
    backend.note = "the target sent one more answer"
    answer = await _say(backend, tools.repeat_request, request_id="1", modifications={"body": "yz"})

    assert answer == {
        "success": True,
        "status": "DONE",
        "elapsed_ms": 3,
        "response": {
            "status_code": 200,
            "length": 2,
            "headers": {"Content-Length": "2"},
            "body": "ok",
            "body_truncated": False,
        },
        "request_id": "2",
        "note": "the target sent one more answer",
    }
    ((raw, target),) = backend.sent
    assert raw == b"POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 2\r\n\r\nyz"
    assert target == Target("shop.test", 443, is_tls=True)
    # The replay can be repeated like any other request.
    assert (await _say(backend, tools.repeat_request, request_id="2"))["success"]
    assert backend.sent[1][0] == raw


async def test_a_replay_without_an_answer_says_why(backend: StoreBackend) -> None:
    backend.add()
    backend.answer, backend.error = None, "connection refused"
    answer = await _say(backend, tools.repeat_request, request_id="1")
    assert (answer["success"], answer["status"], answer["response"]) == (False, "ERROR", None)
    assert (answer["error"], answer["request_id"]) == ("connection refused", "2")


@pytest.mark.parametrize(
    ("request_id", "modifications", "error"),
    [
        ("404", {}, "not found"),
        ("1", {"header": {"A": "b"}}, "Unknown modification"),
        ("1", {"url": "shop.test"}, "Invalid URL"),
        ("1", {"headers": {"A": "{{secret:nobody}}"}}, "nobody"),
    ],
)
async def test_a_mistake_sends_nothing(
    backend: StoreBackend, request_id: str, modifications: dict[str, Any], error: str
) -> None:
    backend.add()
    answer = await _say(
        backend, tools.repeat_request, request_id=request_id, modifications=modifications
    )
    assert answer["success"] is False
    assert error in answer["error"]
    assert backend.sent == []


async def test_what_cannot_be_repeated_as_it_was_says_so(backend: StoreBackend) -> None:
    upload = "POST / HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 99\r\n\r\npart"
    note = "only the first 10485760 bytes of the request body were recorded"
    backend.add(upload, error=note)
    backend.add('{"op": "delete"}', None, method="WEBSOCKET", protocol="websocket")
    for request_id, reason in (("1", "not complete"), ("2", "WebSocket")):
        answer = await _say(backend, tools.repeat_request, request_id=request_id)
        assert answer["success"] is False
        assert reason in answer["error"]
        with pytest.raises(ProxyError, match=reason):
            await ProxyTransport(cast("Any", backend)).fetch(request_id)
    assert backend.sent == []
    answer = await _say(
        backend, tools.repeat_request, request_id="1", modifications={"body": "all"}
    )
    assert answer["success"] is True


async def test_the_check_is_told_of_another_host_header(
    backend: StoreBackend, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[dict[str, Any]] = []

    async def check(_ctx: Any, _tool: str, arguments: dict[str, Any]) -> None:
        asked.append(arguments)

    monkeypatch.setattr(tools, "check_action", check)
    backend.add()
    for headers in ({}, {"hOst": "admin.internal"}):
        await _say(
            backend, tools.repeat_request, request_id="1", modifications={"headers": headers}
        )
    assert [arguments.get("host_header") for arguments in asked] == [None, "admin.internal"]


async def test_a_list_does_not_carry_endless_addresses(backend: StoreBackend) -> None:
    backend.add(f"GET /{'a' * 9000}?{'b' * 9000} HTTP/1.1\r\nHost: shop.test\r\n\r\n")
    listed = await _say(backend, tools.list_requests)
    shown = listed["entries"][0]["request"]
    assert (len(shown["path"]), len(shown["query"])) == (4006, 4006)  # with " (cut)" at the end


@pytest.mark.usefixtures("_hard_scope")
@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/api",
        "https://shop.test.evil.test/",
        "https://shop.test@evil.test/",
    ],
)
async def test_a_replay_never_leaves_a_hard_scope(backend: StoreBackend, url: str) -> None:
    backend.add()
    answer = await _say(backend, tools.repeat_request, request_id="1", modifications={"url": url})
    assert "Not sent" in answer["error"]
    # A header naming the allowed host changes nothing about where it goes.
    backend.add(host="evil.test")
    answer = await _say(backend, tools.repeat_request, request_id="2")
    assert "Not sent" in answer["error"]
    assert backend.sent == []
    assert (await _say(backend, tools.repeat_request, request_id="1"))["success"]


# --- target_health, sitemap, scope_rules ---


async def test_websocket_messages_do_not_hide_blocked_answers(backend: StoreBackend) -> None:
    for _ in range(10):
        backend.add(response="HTTP/1.1 429 Slow down\r\n\r\n")
    for _ in range(40):
        backend.add("message", None, method="WEBSOCKET", protocol="websocket")
    health = await _say(backend, tools.target_health, host="shop.test", window=20)
    assert [host["state"] for host in health["hosts"]] == ["rate_limited"]


async def test_the_health_of_a_host_counts_only_its_answers(backend: StoreBackend) -> None:
    for _ in range(20):
        backend.add(response="HTTP/1.1 429 Slow down\r\nRetry-After: 7\r\n\r\n")
        backend.add(host="other.test")
    answer = await _say(backend, tools.target_health, host="shop.test")
    (host,) = answer["hosts"]
    assert (host["host"], host["state"], host["throttled_429"]) == ("shop.test", "rate_limited", 20)
    everything = await _say(backend, tools.target_health)
    assert {entry["host"] for entry in everything["hosts"]} == {"shop.test", "other.test"}
    assert "bare hostname" in (await _say(backend, tools.target_health, host='a" OR b'))["error"]


async def test_the_sitemap_leads_from_a_host_to_a_request(backend: StoreBackend) -> None:
    backend.add("GET /api/orders?id=1 HTTP/1.1\r\n\r\n")
    backend.add("GET /nothing HTTP/1.1\r\n\r\n", "HTTP/1.1 404 No\r\n\r\n")
    hosts = await _say(backend, tools.list_sitemap)
    folders = await _say(backend, tools.list_sitemap, parent_id=hosts["entries"][0]["id"])
    assert folders["hidden_without_content"] == 1
    endpoints = await _say(backend, tools.list_sitemap, parent_id=folders["entries"][0]["id"])
    (endpoint,) = endpoints["entries"]
    detail = await _say(backend, tools.view_sitemap_entry, entry_id=endpoint["id"])
    assert detail["entry"]["parameters"] == {"query": ["id"], "body": []}
    assert (await _say(backend, tools.view_request, request_id=endpoint["last_request_id"]))[
        "content"
    ].startswith("GET /api/orders?id=1")
    wrong = await _say(backend, tools.view_sitemap_entry, entry_id="12")
    assert "Take an id from list_sitemap" in wrong["error"]


async def test_named_filters_can_be_managed(backend: StoreBackend) -> None:
    async def rules(**arguments: Any) -> dict[str, Any]:
        return await _say(backend, tools.scope_rules, **arguments)

    number = (await rules(action="create", scope_name="a", denylist=["*.gif"]))["scope"]["id"]
    changed = await rules(action="update", scope_id=number, scope_name="b", allowlist=["x.test"])
    assert (changed["scope"]["name"], changed["scope"]["allowlist"]) == ("b", ["x.test"])
    assert (await rules(action="get", scope_id=number))["scope"] == changed["scope"]
    assert [scope["id"] for scope in (await rules(action="list"))["scopes"]] == [number]
    assert (await rules(action="delete", scope_id=number))["success"]
    assert (await rules(action="list"))["scopes"] == []
    for broken in (
        {"action": "get"},
        {"action": "create"},
        {"action": "update", "scope_id": number},
        {"action": "update", "scope_id": "99", "scope_name": "x"},
        {"action": "delete"},
        {"action": "delete", "scope_id": "99"},
        {"action": "get", "scope_id": "99"},
    ):
        assert (await rules(**broken))["success"] is False, broken


# --- what other tools use ---


async def test_only_recorded_ids_count_as_evidence(backend: StoreBackend) -> None:
    backend.add()
    ctx: Any = ToolContext({"proxy": backend}, tool_name="t", tool_call_id="c", tool_arguments="{}")
    assert await existing_request_ids(ctx, ["1", "2", "abc"]) == {"1"}
    assert await existing_request_ids(ctx, []) == set()
    ctx.context["proxy"] = None
    with pytest.raises(RuntimeError, match="not available"):
        await existing_request_ids(ctx, ["1"])


async def test_a_refused_call_is_a_warning_and_a_bug_an_error(
    backend: StoreBackend, caplog: pytest.LogCaptureFixture
) -> None:
    def levels() -> list[int]:  # the agents library may write lines of its own
        return [record.levelno for record in caplog.records if record.name.startswith("strix")]

    await _say(backend, tools.list_requests, search="nofield=1")
    assert levels() == [logging.WARNING]
    caplog.clear()
    backend.path = backend.path.parent  # a folder is no history
    assert (await _say(backend, tools.list_requests))["success"] is False
    assert levels() == [logging.ERROR]


async def test_agents_can_use_it_at_the_same_time(backend: StoreBackend) -> None:
    backend.add()
    answers = await asyncio.gather(
        *(_say(backend, tools.repeat_request, request_id="1") for _ in range(10)),
        *(_say(backend, tools.list_requests, search="host=shop.test") for _ in range(10)),
    )
    assert all(answer["success"] for answer in answers)
    assert len({answer.get("request_id") for answer in answers}) == 11


def test_a_replayed_answer_is_masked_before_it_is_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    vault = SecretVault()
    vault.register("token", "tok-123456789")
    monkeypatch.setattr(secrets_vault, "_VAULT", vault)
    raw = b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 8186 + b"tok-123456789"
    replay = ReplayOutcome(ok=True, request_id="2", error=None, elapsed_ms=1, response_raw=raw)

    assert "tok-" not in tools._format_replay_tool_result(replay)
