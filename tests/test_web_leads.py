"""Leads of the local web GUI: access comparisons and anomalies that are no findings yet."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.leads import leads
from strix.tools.coverage import tools as coverage
from strix.tools.diff_replay import tools as diff_replay
from strix.tools.lead_changes import leads_version
from strix.tools.probe_anomalies import tools as probe_anomalies
from tests.test_web_gui import _Gui, _until, gui  # noqa: F401 - fixture


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

LATER = "2999-01-01 00:00:00 UTC"


@pytest.fixture(autouse=True)
def stores(tmp_path: Path) -> Iterator[Path]:
    def reset(folder: Path) -> None:
        folder.mkdir(exist_ok=True)
        coverage.hydrate_coverage_from_disk(folder)
        diff_replay.hydrate_authz_matrix(folder)
        probe_anomalies.hydrate_anomalies(folder)

    reset(tmp_path / "state")
    yield tmp_path / "state"
    reset(tmp_path / "empty")


class _Ctx:
    context: dict[str, Any] = {"agent_id": "a1"}  # noqa: RUF012


def _compare(request_id: str = "5", **changes: Any) -> dict[str, Any]:
    target = {
        "request_id": request_id,
        "method": "GET",
        "url": "https://shop.example/api/orders/7",
        "verdict": "other_identity_gets_owner_data",
        "names_object": True,
        "results": [
            {"identity": "anonymous", "access": "denied", "status": 401, "reason": "probe"},
            {
                "identity": "req:9",
                "access": "same_data",
                "status": 200,
                "reason": "same values",
                "replay_request_id": "31",
            },
        ],
        **changes,
    }
    diff_replay._store([target])
    diff_replay._record_candidates(_Ctx(), [target])  # type: ignore[arg-type]
    return target


def _probe(request_id: str = "5", **changes: Any) -> dict[str, Any]:
    result = {
        "request_id": request_id,
        "method": "GET",
        "url": "https://shop.example/search?q=a",
        "status": "done",
        "mutations_tried": 12,
        "anomalies": [
            {
                "point": "query:q",
                "family": "syntax",
                "mutation": "quote",
                "status": 500,
                "tier": "high",
                "confirmed": True,
                "replay_request_id": "44",
                "signals": [
                    {"signal": "server_error", "detail": "500 instead of 200"},
                    {"signal": "error_signature", "detail": "SQL syntax"},
                ],
            },
            {
                "point": "query:q",
                "family": "type",
                "mutation": "array",
                "status": 200,
                "tier": "low",
                "signals": [{"signal": "shape_change", "detail": "other keys"}],
            },
        ],
        **changes,
    }
    probe_anomalies._store(result)
    probe_anomalies._record_candidates(_Ctx(), result)  # type: ignore[arg-type]
    return result


def _close(row: str, outcome: str = "no_issue_found") -> None:
    closed = coverage.update_coverage_entry(
        entry_id=row, outcome=outcome, evidence="shared on purpose", agent_id=None, agent_name=None
    )
    assert closed["success"], closed


def test_an_access_lead_splits_visitors_from_other_logins() -> None:
    _compare()
    (lead,) = leads()
    assert lead["id"] == "access:5"
    assert lead["candidate"] is True
    assert [r["access"] for r in lead["anonymous"]] == ["denied"]
    assert [(r["identity"], r["access"], r["replay"]) for r in lead["others"]] == [
        ("req:9", "same_data", "31")
    ]
    assert lead["follow_up"]["state"] == "open"
    assert lead["follow_up"]["evidence"] == ""
    assert lead["follow_up"]["surface"] == "GET /api/orders/7"
    assert "IDOR" in lead["guidance"]


def test_a_test_without_a_coverage_row_says_so() -> None:
    _compare(verdict="enforced")
    (lead,) = leads()
    assert (lead["candidate"], lead["follow_up"]) == (False, None)


def test_a_closed_row_shows_its_outcome_until_the_request_is_tested_again() -> None:
    target = _compare()
    _close(leads()[0]["follow_up"]["row"])
    follow_up = leads()[0]["follow_up"]
    assert (follow_up["state"], follow_up["outcome"]) == ("closed", "no_issue_found")
    assert follow_up["evidence"] == "shared on purpose"

    diff_replay._store([target])
    diff_replay._matrix["5"]["tested_at"] = LATER
    coverage._persist_locked()
    assert leads()[0]["follow_up"]["state"] == "tested_again"


def test_each_signal_has_its_own_follow_up() -> None:
    _probe()
    first, second = leads()[0]["anomalies"][0]["signals"]
    assert first["follow_up"]["row"] != second["follow_up"]["row"]
    _close(first["follow_up"]["row"])
    confirmed, low = leads()[0]["anomalies"]
    assert [s["follow_up"]["state"] for s in confirmed["signals"]] == ["closed", "open"]
    assert (confirmed["high"], low["high"], low["confirmed"]) == (True, False, False)
    assert low["signals"][0]["follow_up"] is None


def test_an_unfinished_test_is_not_a_negative_result() -> None:
    _compare(verdict="inconclusive", note="the refusals prove nothing")
    _probe("6", status="aborted", aborted="waf_blocking", anomalies=[])
    _probe("7", anomalies=[], points_untested=["query:q"], anomalies_total=0)
    _probe("8", anomalies=[])
    assert [lead["unclear"] for lead in leads()] == [True, True, True, False]
    assert not any(lead["candidate"] for lead in leads())


def test_one_request_can_be_in_both_lists() -> None:
    _compare()
    _probe()
    assert [lead["id"] for lead in leads()] == ["access:5", "anomaly:5"]


@pytest.mark.parametrize("verdict", ["enforced", "inconclusive"])
def test_a_later_test_does_not_hide_a_lead_that_is_still_open(verdict: str) -> None:
    _compare()
    row = leads()[0]["follow_up"]["row"]
    _compare(verdict=verdict)
    _compare("6", verdict="enforced")  # same address, but it never opened a row
    lead, other = leads()
    assert (lead["candidate"], lead["follow_up"]) == (True, None)
    assert [earlier["row"] for earlier in lead["earlier"]] == [row]
    assert (other["candidate"], other["earlier"]) == (False, [])
    _close(row)
    assert leads()[0]["earlier"] == []


def test_a_later_probe_does_not_hide_signals_that_are_still_open() -> None:
    _probe()
    _probe(status="aborted", aborted="rate_limited", anomalies=[])
    (lead,) = leads()
    assert lead["candidate"] is True
    assert len(lead["earlier"]) == 2


def test_new_leads_come_last_and_the_oldest_drop_out(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe("1001")
    assert len(leads()) == 1
    _compare("1002")
    assert [lead["id"] for lead in leads()] == ["anomaly:1001", "access:1002"]
    monkeypatch.setattr("strix.interface.web.leads.MAX_LEADS", 1)
    diff_replay._matrix["1002"]["tested_at"] = LATER
    coverage._persist_locked()
    assert [lead["id"] for lead in leads()] == ["access:1002"]


@pytest.mark.parametrize(
    ("name", "hidden"),
    [
        *((name, True) for name in ("password", "pwd", "key", "api_key", "code", "sid", "otp")),
        *((name, True) for name in ("X-Amz-Signature", "accessToken", "PHPSESSID", "auth")),
        *((name, False) for name in ("author_id", "authorId", "id", "postcode", "keyword", "q")),
    ],
)
def test_only_credentials_are_hidden_in_an_address(name: str, hidden: bool) -> None:
    _compare(url=f"https://shop.example/a?{name}=value7&x=1")
    assert ("value7" not in leads()[0]["url"]) is hidden


def test_secrets_of_the_target_are_hidden_everywhere() -> None:
    jwt = f"eyJhbGciOiJIUzI1NiJ9.{'eyJzdWIiOiIxMjM0NTY3ODkwIn0'}.{'c2lnbmF0dXJlLXZhbHVl'}"
    result = _probe()
    result["anomalies"][0]["signals"][0]["detail"] = f"trace with {jwt}"
    _probe(anomalies=result["anomalies"], note=f"sent {jwt}")
    assert jwt not in json.dumps(leads())


def test_credentials_in_urls_are_hidden() -> None:
    secret = "abc" + "123xyz"
    _compare(
        url=f"https://shop.example/a?id=7&access_token={secret}&x=1",
        note=f"redirected to /login?session={secret}",
    )
    (lead,) = leads()
    assert lead["url"] == "https://shop.example/a?id=7&access_token=***&x=1"
    assert secret not in json.dumps(lead)


def test_a_damaged_entry_does_not_hide_the_others(stores: Path) -> None:
    good = _compare("6")
    broken = {**good, "request_id": "5", "results": ["nonsense"]}
    (stores / "authz_matrix.json").write_text(json.dumps([broken, good]), encoding="utf-8")
    diff_replay.hydrate_authz_matrix(stores)
    probe_anomalies._store({"request_id": "9", "status": "done", "anomalies": ["nonsense"]})
    shown = {lead["id"]: lead for lead in leads()}
    damaged, fine = shown["access:5"], shown["access:6"]
    assert shown["anomaly:9"]["damaged"] is True
    assert damaged == {"id": "access:5", "kind": "access", "damaged": True}
    assert fine["verdict"] == good["verdict"]


def test_leads_are_only_built_again_after_a_change() -> None:
    _compare()
    before, version = leads(), leads_version()
    assert leads() is before
    _probe()
    assert leads_version() > version
    assert len(leads()) == 2


def test_a_resumed_scan_starts_with_its_own_leads(stores: Path, tmp_path: Path) -> None:
    _compare()
    _probe()
    diff_replay.hydrate_authz_matrix(tmp_path)
    probe_anomalies.hydrate_anomalies(tmp_path)
    assert leads() == []
    diff_replay.hydrate_authz_matrix(stores)
    probe_anomalies.hydrate_anomalies(stores)
    assert len(leads()) == 2


async def test_a_tab_sees_new_leads_and_how_they_end(gui: _Gui) -> None:  # noqa: F811
    tab = await gui.tab()

    def lead(message: dict[str, Any]) -> dict[str, Any]:
        body = message["payload"]
        if body.get("collection") != "leads":
            return {}
        items = [*body.get("items", []), *(o["item"] for o in body.get("operations", []))]
        return items[0] if items else {}

    _compare()
    gui.runtime.controller.notify_changed()
    shown = lead(await _until(tab, lambda message: bool(lead(message))))
    assert shown["follow_up"]["state"] == "open"

    _close(shown["follow_up"]["row"], "reported")
    gui.runtime.controller.notify_changed()
    await _until(tab, lambda m: (lead(m).get("follow_up") or {}).get("state") == "closed")
