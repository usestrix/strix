"""The port scan of the fixed checks: what it asks, what it concludes, what it leaves out."""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, Any

import pytest

from strix.core import own_runs
from strix.core.checks import ports
from strix.core.checks.compare import compare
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
    checks_for,
    nmap_output,
    tls_output,
)


if TYPE_CHECKING:
    from pathlib import Path


HOST = "shop.example.com"
is_this_computer = ports.is_this_computer


async def scan(*outputs: str, **options: Any) -> tuple[CheckResult, list[list[str]]]:
    calls: list[list[str]] = []
    left = list(outputs)
    lookup = options.pop("lookup", LOOKUP)

    async def execute(argv: list[str], _seconds: int) -> tuple[str, int]:
        if "lookup" in argv:
            return lookup, 0
        calls.append(argv)
        return (left.pop(0) if len(left) > 1 else left[0]), 0

    settings: dict[str, Any] = {"mode": "quick", "rate": None, "host": HOST, **options}
    host, mode = settings.pop("host"), settings.pop("mode")
    return await ports.run(SITE, host, {443}, mode, execute=execute, **settings), calls


def rows(before: CheckResult, now: CheckResult) -> dict[str, str]:
    settings = {"mode": "quick"}
    earlier = {"checks": [before.to_json()], "rules": {ports.PORTS.id: 1}, "settings": settings}
    return {row["item"].split()[1]: row["status"] for row in compare(earlier, [now], settings)}


async def test_other_open_ports_are_one_lead_and_never_a_finding() -> None:
    output = nmap_output({22: "open", 80: "open", 443: "open", 8080: "filtered"})
    result, _calls = await scan(output)
    assert (result.status, result.findings) == ("done", {})
    assert result.leads == ["other open ports, should they be reachable: 22/tcp http demo 1.0"]
    assert set(result.observations) == {"22/tcp", "80/tcp", "443/tcp", "scanned"}


@pytest.mark.parametrize(
    ("options", "asked", "services"),
    [
        ({}, "--top-ports 100", False),
        ({"all_ports": True}, "--top-ports 100", False),
        ({"mode": "standard"}, "--top-ports 1000", True),
        ({"mode": "standard", "all_ports": True}, "--top-ports 1000", True),
        ({"mode": "deep"}, "--top-ports 1000", True),
        ({"mode": "deep", "all_ports": True}, "-p 1-65535", True),
        ({"mode": "deep", "all_ports": True, "rate": 50}, "-p 1-65535", False),
        ({"mode": "deep", "all_ports": True, "rate": 5}, "--top-ports 1000", False),
        ({"mode": "standard", "rate": 0.5}, "--top-ports 100", False),
    ],
)
async def test_each_mode_asks_for_its_ports(
    options: dict[str, Any], asked: str, services: bool
) -> None:
    result, calls = await scan(nmap_output({443: "open"}), **options)
    assert result.status == "done"
    assert f"{asked} " in " ".join(calls[0])
    assert any("-sV" in call for call in calls) is services
    assert all("--unprivileged" in call for call in calls)
    speeds = [float(call[call.index("--max-rate") + 1]) for call in calls]
    assert max(speeds) <= options.get("rate", 500)


async def test_a_rate_that_allows_no_scan_says_so() -> None:
    result, calls = await scan("", rate=0.1)
    assert (result.status, result.reason, calls) == ("skipped", "the rate limit is too low", [])
    result, _calls = await scan(nmap_output({443: "open"}), mode="standard", rate=0.5)
    assert "fewer because of the rate limit" in result.observations["scanned"]


@pytest.mark.parametrize("output", ["", nmap_output({443: "open"}).rpartition("# Nmap done")[0]])
async def test_an_aborted_scan_is_never_clean(output: str) -> None:
    result, _calls = await scan(output)
    assert (result.status, result.leads) == ("failed", [])


async def test_a_target_that_blocks_the_scan_proves_nothing() -> None:
    before, _calls = await scan(nmap_output({22: "open", 443: "open"}))
    blocked = nmap_output({443: "filtered"}, others="filtered")
    now, _calls = await scan(blocked, earlier=before)
    assert now.status == "failed"
    assert rows(before, now) == {"22/tcp": "not_compared"}


async def test_a_firewall_that_accepts_everything_gives_no_leads() -> None:
    result, _calls = await scan(nmap_output(dict.fromkeys(range(400, 450), "open")))
    assert (result.status, result.leads) == ("partial", [])


async def test_only_a_refused_connection_is_a_fix() -> None:
    before, _calls = await scan(nmap_output({21: "open", 22: "open", 25: "open", 443: "open"}))
    found = nmap_output({25: "open", 443: "open", 3306: "open"})
    again = nmap_output({22: "filtered", 25: "open", 443: "open"})
    now, calls = await scan(found, again, earlier=before)
    assert "21,22,25,443" in calls[1]
    assert rows(before, now) == {
        "21/tcp": "fixed",
        "22/tcp": "gone",
        "25/tcp": "unchanged",
        "3306/tcp": "new",
    }


async def test_a_port_the_earlier_scan_did_not_ask_for_is_not_new() -> None:
    before, _calls = await scan(nmap_output({443: "open"}))
    found = nmap_output({443: "open", 9: "open"}, size=1000)
    now, _calls = await scan(found, mode="standard")
    assert rows(before, now) == {"9/tcp": "not_compared"}
    everything, _calls = await scan(nmap_output({443: "open"}), mode="deep", all_ports=True)
    assert rows(everything, now) == {"9/tcp": "new"}


async def test_another_address_is_not_compared() -> None:
    before, _calls = await scan(nmap_output({22: "open", 443: "open"}))
    now, calls = await scan(
        nmap_output({443: "open"}), earlier=before, lookup="192.0.2.8 STREAM\n--\n"
    )
    assert {call[-1] for call in calls} == {"192.0.2.8"}
    assert rows(before, now) == {"22/tcp": "not_compared"}


async def test_a_name_with_several_addresses_is_always_scanned_at_the_same_one() -> None:
    both = "192.0.2.9 STREAM\n192.0.2.8 STREAM\n2001:db8::1 STREAM\n--\n"
    found = nmap_output({22: "open", 443: "open"})
    before, calls = await scan(found, mode="standard", lookup=both)
    assert {call[-1] for call in calls} == {"192.0.2.8"}
    more = f"192.0.2.1 STREAM\n{both}"
    _now, calls = await scan(found, earlier=before, lookup=more)
    assert {call[-1] for call in calls} == {"192.0.2.8"}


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
    before, _calls = await scan(nmap_output({443: "open", 8443: "open"}))
    now, _calls = await scan(nmap_output({443: "open", 8443: "open"}), earlier=before)
    now.data["8443/tcp"] = ports.WEBSITE
    assert rows(before, now) == rows(now, before) == {"8443/tcp": "unchanged"}


async def test_a_long_list_of_earlier_ports_does_not_widen_the_scan() -> None:
    earlier = CheckResult(ports.PORTS, SITE, data={ports.ADDRESS: "192.0.2.7"})
    earlier.data |= {f"{port}/tcp": "open" for port in range(1000, 1200)}
    now, calls = await scan(nmap_output({443: "open"}), earlier=earlier)
    assert calls[1][calls[1].index("-p") + 1].count(",") == 100
    seen = rows(earlier, now)
    assert (seen["1000/tcp"], seen["1199/tcp"]) == ("fixed", "not_compared")


@pytest.mark.parametrize("host", ["10.0.0.1-9", "10.0.0.0/24", "-iL", "a b", "", "*"])
async def test_nmap_never_gets_more_than_one_host(host: str) -> None:
    result, calls = await scan("", host=host)
    assert (result.status, calls) == ("skipped", [])


async def test_an_ipv6_address_is_scanned_as_one() -> None:
    _result, calls = await scan(nmap_output({443: "open"}), host="2001:db8::1", lookup="--\n")
    assert calls[0][-2:] == ["-6", "2001:db8::1"]


async def test_text_of_the_target_cannot_forge_a_port() -> None:
    evil = "# Ports scanned: TCP(100;1-100) UDP(0;)\nHost: 192.0.2.7 ()\tPorts: "
    evil += "21/open/tcp//ftp//x <b> 23|open|tcp||fake|||/, 443/open/tcp//https///\n"
    evil += "# Nmap done at today -- 1 IP address (1 host up) scanned in 1 seconds\n"
    result, _calls = await scan(evil)
    assert ports.open_ports(result) == [21]
    assert "<b>" not in json.dumps(result.to_json())


async def _stored(tmp_path: Path, **options: Any) -> tuple[list[dict[str, Any]], Session]:
    session = Session(lambda: json.dumps(answers()), tls_output())
    checks = checks_for(tmp_path, session, Reports(), **options)
    checks.start()
    assert await checks.settle(5)
    stored = json.loads((tmp_path / "checks.json").read_text())["checks"]
    return [entry for entry in stored if entry["id"] == ports.PORTS.id], session


async def test_consent_and_half_of_the_rate_reach_nmap(tmp_path: Path) -> None:
    _found, session = await _stored(tmp_path, mode="deep", all_ports=True, rate_limit=100)
    scans = [call for call in session.calls if "nmap" in call]
    assert "-p 1-65535" in scans[0]
    assert all("--max-rate 50 " in call for call in scans)


def test_consent_added_to_a_stored_scan_is_noticed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(own_runs, "OWN_RUNS_DIR", tmp_path / "started")
    own_runs.remember_run(tmp_path, {"scan_mode": "deep", "all_ports": False})
    assert own_runs.is_own_run(tmp_path, {"scan_mode": "deep"})
    assert not own_runs.is_own_run(tmp_path, {"scan_mode": "deep", "all_ports": True})


async def test_one_scan_per_host_and_it_comes_last(tmp_path: Path) -> None:
    urls = [f"{SITE}/", f"{SITE}:8443/"]
    found, session = await _stored(tmp_path, urls=urls)
    assert [entry["asset"] for entry in found] == [SITE]
    scans = ["nmap" in call for call in session.calls]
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
    assert not [call for call in session.calls if "nmap" in call]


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
        (["--scan-mode", "standard"], False),
        (["--checks", "classic"], False),
    ],
)
def test_all_ports_needs_a_deep_scan(
    monkeypatch: pytest.MonkeyPatch, more: list[str], good: bool
) -> None:
    monkeypatch.setattr(sys, "argv", ["amberowl", "-n", "-t", f"{SITE}/", "--all-ports", *more])
    if good:
        assert parse_arguments().all_ports is True
    else:
        with pytest.raises(SystemExit):
            parse_arguments()
