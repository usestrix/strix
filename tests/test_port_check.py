"""The port scan of the fixed checks: what it asks, what it concludes, what it leaves out."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pytest

from strix.core import own_runs
from strix.core.checks import ports
from strix.core.checks.common_ports import COMMON
from strix.core.checks.compare import compare
from strix.core.checks.levels import PRESETS
from strix.core.checks.web import CheckResult
from strix.core.scope_policy import ScopePolicy
from strix.interface.cli_args import parse_arguments
from tests.test_fixed_checks import (
    LOOKUP,
    SITE,
    Reports,
    Session,
    _clean,  # noqa: F401 - fixture
    answers,
    asked_ports,
    checks_for,
    port_answer,
    tls_output,
)


if TYPE_CHECKING:
    from pathlib import Path


HOST = "shop.example.com"
is_this_computer = ports.is_this_computer
Answer = Callable[[list[str]], str]


def seen(states: dict[int, str], **options: str) -> Answer:
    """A run of the helper that sees ``states`` and answers for exactly the ports asked."""
    return lambda argv: port_answer(argv, states, **options)


async def scan(*outputs: str | Answer, **options: Any) -> tuple[CheckResult, list[list[str]]]:
    calls: list[list[str]] = []
    left = list(outputs)
    lookup = options.pop("lookup", LOOKUP)

    async def execute(argv: list[str], _seconds: int) -> tuple[str, int]:
        if "lookup" in argv:
            return lookup, 0
        calls.append(argv)
        output = left.pop(0) if len(left) > 1 else left[0]
        return (output if isinstance(output, str) else output(argv)), 0

    settings: dict[str, Any] = {"level": "100", "rate": None, "host": HOST, **options}
    host, level = settings.pop("host"), settings.pop("level")
    return await ports.run(SITE, host, {443}, level, execute=execute, **settings), calls


def rows(before: CheckResult, now: CheckResult) -> dict[str, str]:
    settings = {"mode": "quick"}
    earlier = {"checks": [before.to_json()], "rules": {ports.PORTS.id: 1}, "settings": settings}
    return {row["item"].split()[1]: row["status"] for row in compare(earlier, [now], settings)}


async def test_other_open_ports_are_one_lead_and_never_a_finding() -> None:
    states = {22: "open", 80: "open", 443: "open", 6379: "open", 8080: "filtered"}

    def output(argv: list[str]) -> str:
        return json.dumps(json.loads(port_answer(argv, states)) | {"greetings": {22: "SSH-2.0-x"}})

    result, _calls = await scan(output)
    assert (result.status, result.findings) == ("done", {})
    assert result.leads == [
        'other open ports, should they be reachable: 22/tcp says "SSH-2.0-x", '
        "6379/tcp usually redis"
    ]
    assert set(result.observations) == {"22/tcp", "80/tcp", "443/tcp", "6379/tcp", "scanned"}


@pytest.mark.parametrize(
    ("options", "asked"),
    [
        ({}, 100),
        ({"level": "1000"}, 1000),
        ({"level": "all"}, 65535),
        ({"level": "all", "rate": 50}, 65535),
        ({"level": "all", "rate": 5}, 1000),
        ({"level": "1000", "rate": 0.5}, 100),
    ],
)
async def test_each_level_asks_for_its_ports(options: dict[str, Any], asked: int) -> None:
    result, calls = await scan(seen({443: "open"}), **options)
    assert result.status == "done"
    assert len(asked_ports(calls[0])) == asked
    assert asked_ports(calls[1]) == [443]
    speeds = [float(call[-4]) for call in calls]
    assert max(speeds) <= options.get("rate", 500)


def test_the_lists_of_common_ports_are_complete() -> None:
    for size, listed in COMMON.items():
        assert len(set(listed)) == len(listed) == size
        assert set(listed) <= set(range(1, 65536))
    assert set(COMMON[100]) < set(COMMON[1000])


async def test_a_rate_that_allows_no_scan_says_so() -> None:
    result, calls = await scan("", rate=0.1)
    assert (result.status, result.reason, calls) == ("skipped", "the rate limit is too low", [])
    result, _calls = await scan(seen({443: "open"}), level="1000", rate=0.5)
    assert "fewer because of the rate limit" in result.observations["scanned"]


@pytest.mark.parametrize(
    "output",
    ["", '{"states": "oo', '{"states": "oo", "greetings": {}}', '{"states": "xx"}', "[]", "7"],
)
async def test_an_aborted_scan_is_never_clean(output: str) -> None:
    result, _calls = await scan(output)
    assert (result.status, result.leads) == ("failed", [])


async def test_a_target_that_blocks_the_scan_proves_nothing() -> None:
    before, _calls = await scan(seen({22: "open", 443: "open"}))
    blocked = seen({443: "filtered"}, others="filtered")
    now, _calls = await scan(blocked, earlier=before)
    assert now.status == "failed"
    assert rows(before, now) == {"22/tcp": "not_compared"}


async def test_a_firewall_that_accepts_everything_gives_no_leads() -> None:
    result, _calls = await scan(seen(dict.fromkeys(COMMON[100][:50], "open")))
    assert (result.status, result.leads) == ("partial", [])


async def test_only_a_refused_connection_is_a_fix() -> None:
    before, _calls = await scan(seen({21: "open", 22: "open", 25: "open", 443: "open"}))
    found = seen({25: "open", 443: "open", 3306: "open"})
    again = seen({22: "filtered", 25: "open", 443: "open"})
    now, calls = await scan(found, again, earlier=before)
    assert asked_ports(calls[1]) == [21, 22, 25, 443]
    assert rows(before, now) == {
        "21/tcp": "fixed",
        "22/tcp": "gone",
        "25/tcp": "unchanged",
        "3306/tcp": "new",
    }


async def test_a_port_the_earlier_scan_did_not_ask_for_is_not_new() -> None:
    before, _calls = await scan(seen({443: "open"}))
    found = seen({443: "open", 9: "open"})
    now, _calls = await scan(found, level="1000")
    assert rows(before, now) == {"9/tcp": "not_compared"}
    everything, _calls = await scan(seen({443: "open"}), level="all")
    assert rows(everything, now) == {"9/tcp": "new"}


@pytest.mark.parametrize(
    ("scanned", "status"), [("8f0e4b1c2d3a4f5e", "not_compared"), ("all", "new")]
)
async def test_a_scan_with_nmap_did_not_ask_for_the_same_ports(scanned: str, status: str) -> None:
    """Before ADR-0043 the most common ports were those of nmap. All ports are all ports."""
    before, _calls = await scan(seen({22: "open", 443: "open"}))
    before.data[ports.SCANNED] = scanned
    now, _calls = await scan(seen({443: "open", 3306: "open"}), earlier=before)
    assert rows(before, now) == {"22/tcp": "fixed", "3306/tcp": status}


async def test_another_address_is_not_compared() -> None:
    before, _calls = await scan(seen({22: "open", 443: "open"}))
    now, calls = await scan(seen({443: "open"}), earlier=before, lookup="192.0.2.8 STREAM\n--\n")
    assert {call[6] for call in calls} == {"192.0.2.8"}
    assert rows(before, now) == {"22/tcp": "not_compared"}


async def test_a_name_with_several_addresses_is_always_scanned_at_the_same_one() -> None:
    both = "192.0.2.9 STREAM\n192.0.2.8 STREAM\n2001:db8::1 STREAM\n--\n"
    found = seen({22: "open", 443: "open"})
    before, calls = await scan(found, level="1000", lookup=both)
    assert {call[6] for call in calls} == {"192.0.2.8"}
    more = f"192.0.2.1 STREAM\n{both}"
    _now, calls = await scan(found, earlier=before, lookup=more)
    assert {call[6] for call in calls} == {"192.0.2.8"}


@pytest.mark.parametrize(
    ("host", "lookup"),
    [
        (HOST, "192.168.65.254 STREAM\n--\n192.168.65.254 STREAM\n"),
        (HOST, "192.0.2.7 STREAM\n127.0.0.1 STREAM\n--\n"),
        ("192.168.65.254", "--\n192.168.65.254 STREAM\n"),
        (HOST, "--\n"),
    ],
)
async def test_a_name_that_leads_to_this_computer_is_not_scanned(host: str, lookup: str) -> None:
    result, calls = await scan("", host=host, lookup=lookup)
    assert (result.status, calls) == ("skipped", [])


async def test_a_port_that_became_a_target_is_still_open() -> None:
    before, _calls = await scan(seen({443: "open", 8443: "open"}))
    now, _calls = await scan(seen({443: "open", 8443: "open"}), earlier=before)
    now.data["8443/tcp"] = ports.WEBSITE
    assert rows(before, now) == rows(now, before) == {"8443/tcp": "unchanged"}


async def test_a_long_list_of_earlier_ports_does_not_widen_the_scan() -> None:
    earlier = CheckResult(ports.PORTS, SITE, data={ports.ADDRESS: "192.0.2.7"})
    earlier.data |= {f"{port}/tcp": "open" for port in range(1000, 1200)}
    now, calls = await scan(seen({443: "open"}), earlier=earlier)
    assert len(asked_ports(calls[1])) == 101
    found = rows(earlier, now)
    assert (found["1000/tcp"], found["1199/tcp"]) == ("fixed", "not_compared")


@pytest.mark.parametrize("host", ["10.0.0.1-9", "10.0.0.0/24", "-iL", "a b", "", "*"])
async def test_never_more_than_one_host(host: str) -> None:
    result, calls = await scan("", host=host)
    assert (result.status, calls) == ("skipped", [])


async def test_an_ipv6_address_is_scanned_as_one() -> None:
    _result, calls = await scan(seen({443: "open"}), host="2001:db8::1", lookup="--\n")
    assert calls[0][6] == "2001:db8::1"


async def test_text_of_the_target_is_cleaned() -> None:
    evil = '"}, "states": "ooo", 23/tcp usually telnet <b>\x1b[31m'
    result, _calls = await scan(seen({21: "open", 443: "open"}, says=evil))
    assert ports.open_ports(result) == [21]
    assert result.leads[0].count('"') == 2
    assert result.leads[0].endswith('"')
    assert "<b>" not in json.dumps(result.to_json())
    assert "\\u001b" not in json.dumps(result.to_json())


async def _stored(tmp_path: Path, **options: Any) -> tuple[list[dict[str, Any]], Session]:
    session = Session(lambda: json.dumps(answers()), tls_output())
    checks = checks_for(tmp_path, session, Reports(), **options)
    checks.start()
    assert await checks.settle(5)
    stored = json.loads((tmp_path / "checks.json").read_text())["checks"]
    return [entry for entry in stored if entry["id"] == ports.PORTS.id], session


async def test_consent_and_half_of_the_rate_reach_the_scan(tmp_path: Path) -> None:
    _found, session = await _stored(
        tmp_path, levels={**PRESETS["deep"], "ports": "all"}, rate_limit=100
    )
    scans = [call for call in session.calls if "port_probe" in call]
    assert " 1-65535 50 " in scans[0]
    assert " 443 50 " in scans[1]


def test_consent_added_to_a_stored_scan_is_noticed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(own_runs, "OWN_RUNS_DIR", tmp_path / "started")
    own_runs.remember_run(tmp_path, {"scan_mode": "deep", "all_ports": False})
    assert own_runs.is_own_run(tmp_path, {"scan_mode": "deep"})
    assert not own_runs.is_own_run(tmp_path, {"scan_mode": "deep", "all_ports": True})
    assert own_runs.is_own_run(tmp_path, {"scan_mode": "deep", "check_levels": {}})
    planted = {"scan_mode": "deep", "check_levels": {"ports": "all"}}
    assert not own_runs.is_own_run(tmp_path, planted)


async def test_one_scan_per_host_and_it_comes_last(tmp_path: Path) -> None:
    urls = [f"{SITE}/", f"{SITE}:8443/"]
    found, session = await _stored(tmp_path, urls=urls)
    assert [entry["asset"] for entry in found] == [SITE]
    scans = ["port_probe" in call for call in session.calls]
    assert scans == sorted(scans)
    assert any("443,8443" in call for call in session.calls)


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"upstream_proxy": "http://proxy.example:3128"}, "an upstream proxy is set"),
        ({"urls": ["http://localhost:3000/"]}, "this computer, only the given port is tested"),
        ({"scope": ScopePolicy.build([], ["other.example"])}, "outside the scope"),
    ],
)
async def test_where_no_port_scan_may_run(
    tmp_path: Path, options: dict[str, Any], reason: str
) -> None:
    [entry], session = await _stored(tmp_path, **options)
    assert (entry["status"], entry["reason"]) == ("skipped", reason)
    assert not [call for call in session.calls if "port_probe" in call]


def test_every_name_of_this_computer_is_recognised(monkeypatch: pytest.MonkeyPatch) -> None:
    known = {"me.example": "127.0.0.1", "shop.example": "192.0.2.7"}
    monkeypatch.setattr(
        ports.socket, "getaddrinfo", lambda host, _port: [(0, 0, 0, "", (known.get(host, host), 0))]
    )
    for host in ("localhost", "app.localhost", "host.docker.internal.", "127.0.0.1", "::1"):
        assert is_this_computer(host)
    assert is_this_computer("me.example")
    assert not is_this_computer("shop.example")


@pytest.mark.parametrize(
    ("more", "good"),
    [
        ([], True),
        (["--scan-mode", "deep"], True),
        (["--scan-mode", "standard"], True),
        (["--checks", "classic"], False),
    ],
)
def test_all_ports_needs_the_fixed_checks(
    monkeypatch: pytest.MonkeyPatch, more: list[str], good: bool
) -> None:
    monkeypatch.setattr(sys, "argv", ["amberowl", "-n", "-t", f"{SITE}/", "--all-ports", *more])
    if good:
        assert parse_arguments().all_ports is True
    else:
        with pytest.raises(SystemExit):
            parse_arguments()
