"""Tests for target traffic health (429/5xx/WAF) and the --rate-limit policy."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.agents.prompt import render_scope_prompt
from strix.core import traffic
from strix.core.inputs import build_scope_context
from strix.core.traffic import (
    detect_waf,
    is_block_page,
    retry_after,
    tally,
    traffic_policy,
    verdict,
)
from strix.interface.cli_args import parse_arguments
from strix.tools.proxy import tools as proxy_tools
from strix.tools.proxy.backend import (
    Exchange,
    HistoryPage,
    HistoryRow,
    RequestInfo,
    ResponseInfo,
)


if TYPE_CHECKING:
    from collections.abc import Sequence


WHEN = datetime.now(UTC)


_CLOUDFLARE_403 = (
    "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nCF-RAY: 8a1b2c3d4e5f-FRA\r\n\r\n"
    "<title>Attention Required! | Cloudflare</title>"
)
_THROTTLED = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n"


@pytest.mark.parametrize(
    ("raw", "vendor"),
    [
        (_CLOUDFLARE_403, "Cloudflare"),
        ("HTTP/1.1 403 Forbidden\r\nServer: AkamaiGHost\r\n\r\nReference #18.6f2d1402", "Akamai"),
        ("HTTP/1.1 403 Forbidden\r\nX-Amzn-WAF-Action: block\r\n\r\n", "AWS WAF"),
        (
            "HTTP/1.1 403 Forbidden\r\n\r\nRequest unsuccessful. Incapsula incident ID: 1-2",
            "Imperva",
        ),
        ("HTTP/1.1 200 OK\r\n\r\nThe requested URL was rejected. Please consult", "F5 BIG-IP ASM"),
        ("HTTP/1.1 403 Forbidden\r\nX-Sucuri-ID: 1\r\n\r\n", "Sucuri"),
        ("HTTP/1.1 406 Not Acceptable\r\n\r\nNot Acceptable! ModSecurity", "ModSecurity"),
        ("HTTP/1.1 403 Forbidden\r\nServer: nginx\r\n\r\nforbidden", None),
    ],
)
def test_waf_vendors_are_recognized(raw: str, vendor: str | None) -> None:
    assert detect_waf(raw) == vendor


def test_retry_after_is_read_from_headers() -> None:
    assert retry_after(_THROTTLED) == "30"
    assert retry_after("HTTP/1.1 200 OK\r\n\r\n") == ""


def _entries(host: str, codes: Sequence[int | None]) -> list[dict[str, Any]]:
    return [{"host": host, "status_code": code} for code in codes]


def test_recent_429s_mean_rate_limited() -> None:
    hosts = tally(_entries("api.example.test", [429] * 8 + [200] * 30))
    result = verdict(hosts["api.example.test"], rate_limit=8)

    assert result["state"] == "rate_limited"
    assert result["throttled_429"] == 8
    assert result["recent_blocked"] == "8/20"
    assert "at most 2 request(s)/second" in result["advice"][0]


def test_old_429s_with_recovery_are_ok_with_a_note() -> None:
    # Newest first: the recent window is clean, the 429s are older.
    hosts = tally(_entries("api.example.test", [200] * 25 + [429] * 5))
    result = verdict(hosts["api.example.test"])
    assert result["state"] == "ok"
    assert "Earlier 429s" in result["advice"][0]


def test_5xx_under_load_is_degraded() -> None:
    hosts = tally(_entries("shop.example.test", [503] * 6 + [502] * 2 + [200] * 12))
    result = verdict(hosts["shop.example.test"])
    assert result["state"] == "degraded"
    assert any("stop fuzzing" in line for line in result["advice"])


def test_waf_blocking_warns_that_blocks_are_not_negatives() -> None:
    health = tally(_entries("www.example.test", [403] * 10 + [200] * 10))["www.example.test"]
    health.waf.append("Cloudflare")
    health.block_pages = 1
    result = verdict(health)
    assert result["state"] == "waf_blocking"
    assert result["waf"] == ["Cloudflare"]
    assert any("not a negative result" in line for line in result["advice"])


def test_missing_responses_are_ignored() -> None:
    hosts = tally(_entries("x.example.test", [None, None, 200]))
    assert hosts["x.example.test"].total == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (5, {"rate_limit": "5", "delay_seconds": "0.2", "threads": 5}),
        (0.5, {"rate_limit": "0.5", "delay_seconds": "2", "threads": 1}),
        (50, {"rate_limit": "50", "delay_seconds": "0.02", "threads": 10}),
        (None, None),
        (0, None),
        (True, None),
        ("5", None),
    ],
)
def test_traffic_policy_values(value: Any, expected: dict[str, Any] | None) -> None:
    assert traffic_policy(value) == expected


def test_scope_prompt_carries_the_policy_only_when_set() -> None:
    with_limit = build_scope_context({"targets": [], "rate_limit": 2})
    assert with_limit["traffic_policy"]["rate_limit"] == "2"
    prompt = render_scope_prompt(with_limit)
    assert "TRAFFIC POLICY" in prompt
    assert "ffuf `-rate 2 -t 2`" in prompt
    assert "sqlmap `--delay=0.5 --threads=1`" in prompt

    without = build_scope_context({"targets": []})
    assert "traffic_policy" not in without
    assert "TRAFFIC POLICY" not in render_scope_prompt(without)


def test_cli_rate_limit_is_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    base = ["strix", "-n", "-t", "https://a.example.test", "--rate-limit"]
    monkeypatch.setattr(sys, "argv", [*base, "3"])
    assert parse_arguments().rate_limit == 3.0

    monkeypatch.setattr(sys, "argv", [*base, "0"])
    with pytest.raises(SystemExit):
        parse_arguments()


def _row(request_id: str, host: str, code: int | None) -> HistoryRow:
    request = RequestInfo(request_id, host, 443, "GET", "/", "", True, WHEN)  # noqa: FBT003
    response = None if code is None else ResponseInfo(request_id, code, 0, WHEN, None)
    return HistoryRow(request_id, request, response)


async def test_target_health_tool_reports_waf_and_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = [
        _row("1", "www.example.test", 403),
        _row("2", "www.example.test", 403),
        _row("3", "www.example.test", 200),
        _row("4", "api.example.test", 429),
        _row("5", "api.example.test", 429),
        _row("6", "api.example.test", 200),
        _row("7", "api.example.test", None),
    ]
    raws = {"1": _CLOUDFLARE_403, "2": _CLOUDFLARE_403, "4": _THROTTLED, "5": _THROTTLED}
    seen_filters: list[str | None] = []
    fetched: list[str] = []

    async def _list(*, filter_: str | None, first: int) -> HistoryPage:
        assert first in {200, 20}
        seen_filters.append(filter_)
        return HistoryPage(rows, False, False, None, None)  # noqa: FBT003

    async def _get(request_id: str) -> Exchange:
        fetched.append(request_id)
        request = next(row.request for row in rows if row.request.id == request_id)
        return Exchange(request, None, raws[request_id].encode())

    async def _client(_ctx: Any) -> Any:
        return SimpleNamespace(list_requests=_list, get_exchange=_get)

    monkeypatch.setattr(proxy_tools, "_ctx_client", _client)

    async def _invoke(args: dict[str, Any]) -> dict[str, Any]:
        ctx: ToolContext[Any] = ToolContext(
            context={},
            tool_name=proxy_tools.target_health.name,
            tool_call_id="call-1",
            tool_arguments="{}",
        )
        raw = await proxy_tools.target_health.on_invoke_tool(ctx, json.dumps(args))
        return cast("dict[str, Any]", json.loads(raw))

    result = await _invoke({})
    assert result["success"]
    assert result["responses_analyzed"] == 7
    by_host = {entry["host"]: entry for entry in result["hosts"]}
    assert by_host["www.example.test"]["state"] == "waf_blocking"
    assert by_host["www.example.test"]["waf"] == ["Cloudflare"]
    assert by_host["api.example.test"]["state"] == "rate_limited"
    assert by_host["api.example.test"]["retry_after"] == "30"
    assert result["hosts"][0]["host"] == "www.example.test"
    assert sorted(fetched) == ["1", "2", "4", "5"]

    await _invoke({"host": "api.example.test", "window": 5})
    assert seen_filters[-1] == "-method=WEBSOCKET host=api.example.test"

    bad = await _invoke({"host": 'x" OR "1'})
    assert not bad["success"]


def test_gateway_errors_under_load_read_as_degraded() -> None:
    entries = [{"host": "app.test", "status_code": 504}] * 30
    entries += [{"host": "app.test", "status_code": 200}] * 5
    health = tally(entries)["app.test"]
    assert verdict(health)["state"] == "degraded"


def test_back_off_advice_stays_within_scan_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(traffic, "_scan_rate_limit", None)
    traffic.set_scan_rate_limit(0.5)
    health = tally([{"host": "app.test", "status_code": 429}] * 20)["app.test"]
    advice = " ".join(verdict(health)["advice"])
    assert "at most 0.125 request(s)/second" in advice
    traffic.set_scan_rate_limit(None)
    advice = " ".join(verdict(health)["advice"])
    assert "at most 2.5 request(s)/second" in advice


@pytest.mark.parametrize(
    ("raw", "blocked"),
    [
        (_CLOUDFLARE_403, True),
        ("HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\n\r\n", True),
        ("HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\nerror code: 1020", True),
        (
            "HTTP/1.1 403 x\r\nServer: AkamaiGHost\r\n\r\nYou don't have permission to access "
            "this server.<P>Reference&#32;&#35;18&#46;6f2d",
            True,
        ),
        ("HTTP/1.1 503 x\r\nServer: AkamaiGHost\r\n\r\nReference #97.6f2d origin error", False),
        ("HTTP/1.1 403 x\r\nX-Amzn-WAF-Action: captcha\r\n\r\n", True),
        ("HTTP/1.1 403 x\r\n\r\nIncapsula incident ID: 1-2", True),
        # The vendor is in front, but the refusal is the application's own.
        ('HTTP/1.1 403 x\r\nServer: cloudflare\r\nCF-RAY: 1\r\n\r\n{"error":"role"}', False),
        ("HTTP/1.1 403 x\r\nX-Azure-Ref: 1\r\n\r\nforbidden", False),
    ],
)
def test_block_pages_are_told_from_vendor_headers(raw: str, blocked: bool) -> None:
    assert is_block_page(raw, 403) is blocked


@pytest.mark.parametrize(
    ("codes", "state"),
    [
        ([429] * 10 + [200] * 10, "rate_limited"),
        ([503] * 10 + [200] * 10, "degraded"),
        ([403] * 12 + [200] * 8, "blocking"),
        ([403] * 7 + [200] * 13, "waf_present"),
    ],
)
def test_a_vendor_in_front_does_not_mask_the_real_state(codes: list[int], state: str) -> None:
    health = tally(_entries("www.example.test", codes))["www.example.test"]
    health.waf.append("Cloudflare")
    result = verdict(health)
    assert result["state"] == state
    assert any("no block page known" in line for line in result["advice"])


def test_only_vendors_that_block_with_200_count_at_any_status() -> None:
    f5 = "HTTP/1.1 200 OK\r\n\r\nThe requested URL was rejected. Please consult"
    assert is_block_page(f5, 200) is True
    # Imperva adds this script to ordinary pages.
    assert is_block_page('HTTP/1.1 200 OK\r\n\r\n<script src="/_Incapsula_Resource">', 200) is False
    assert is_block_page("HTTP/1.1 200 OK\r\n\r\nHow to configure ModSecurity", 200) is False


def test_a_single_block_page_among_good_replies_is_not_an_ongoing_block() -> None:
    entries = [{"host": "app.test", "status_code": 403}]
    entries += [{"host": "app.test", "status_code": 200}] * 19
    health = tally(entries)["app.test"]
    health.block_pages = 1
    assert verdict(health)["state"] == "waf_present"
