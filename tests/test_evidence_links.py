"""Machine-checked evidence closes coverage rows and adds the proving replay."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

import pytest

from strix.tools.coverage.tools import (
    find_coverage_entry,
    get_coverage_entries,
    hydrate_coverage_from_disk,
    record_coverage_entry,
    update_coverage_entry,
)
from strix.tools.diff_replay.tools import (
    AUTHZ_MATRIX_FILENAME,
    coverage_key,
    hydrate_authz_matrix,
)
from strix.tools.reporting import evidence_links as links


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


LEAK = {
    "request_id": "41",
    "method": "GET",
    "url": "https://shop.test/api/orders/7?x=1",
    "verdict": "other_identity_gets_owner_data",
    "results": [
        {"identity": "anonymous", "access": "denied"},
        {"identity": "12", "access": "same_data", "replay_request_id": "901"},
        {"identity": "13", "access": "same_data", "replay_request_id": "902"},
    ],
}


@pytest.fixture(autouse=True)
def state(tmp_path: Path) -> Iterator[Path]:
    (tmp_path / AUTHZ_MATRIX_FILENAME).write_text(
        json.dumps([LEAK, {"request_id": "42", "verdict": "enforced"}]), encoding="utf-8"
    )
    hydrate_authz_matrix(tmp_path)
    hydrate_coverage_from_disk(tmp_path)
    yield tmp_path
    hydrate_authz_matrix(None)


def _authz(ref: str, *, verified: bool = True) -> dict[str, Any]:
    return {"kind": "authz", "ref": ref, "verified": verified, "status": "verified"}


def _oast(ref: str, status: str) -> dict[str, Any]:
    return {"kind": "oast", "ref": ref, "verified": status == "verified", "status": status}


def _open_diff_replay_row() -> str:
    key = coverage_key(cast("dict[str, Any]", LEAK))
    assert key is not None
    assert key == (
        "GET /api/orders/7",
        "authorization: another identity gets the owner's data (diff_replay)",
    )
    recorded = record_coverage_entry(
        surface=key[0],
        risk_area=key[1],
        outcome="needs_follow_up",
        evidence="diff_replay on request 41",
        agent_id="a1",
        agent_name="authz agent",
    )
    return str(recorded["entry_id"])


def _outcome(entry_id: str) -> str:
    return next(e["outcome"] for e in get_coverage_entries() if e["entry_id"] == entry_id)


def test_report_with_verified_authz_closes_the_diff_replay_row() -> None:
    entry_id = _open_diff_replay_row()

    result = links.link_coverage(
        {"success": True, "report_id": "vuln-0001"},
        [_authz("41")],
        agent_id="a2",
        agent_name="reporter",
    )

    assert result["coverage_closed"] == [entry_id]
    assert _outcome(entry_id) == "reported"


def test_merged_report_also_closes_the_row() -> None:
    entry_id = _open_diff_replay_row()
    result = links.link_coverage(
        {"success": True, "merged_into": "vuln-0003", "already_listed": True},
        [_authz("41")],
        agent_id=None,
        agent_name=None,
    )
    assert result["coverage_closed"] == [entry_id]


@pytest.mark.parametrize(
    ("result", "items"),
    [
        ({"success": False, "error": "duplicate"}, [_authz("41")]),
        ({"success": True, "report_id": "vuln-0001"}, [_authz("41", verified=False)]),
        ({"success": True, "report_id": "vuln-0001"}, [_authz("42")]),
    ],
)
def test_row_stays_open_without_a_filed_and_verified_report(
    result: dict[str, Any], items: list[dict[str, Any]]
) -> None:
    entry_id = _open_diff_replay_row()
    out = links.link_coverage(result, items, agent_id=None, agent_name=None)
    assert "coverage_closed" not in out
    assert _outcome(entry_id) == "needs_follow_up"


def test_a_conclusion_reached_meanwhile_is_not_overwritten() -> None:
    entry_id = _open_diff_replay_row()
    update_coverage_entry(
        entry_id=entry_id,
        outcome="ruled_out",
        evidence="public order page by design",
        agent_id="a1",
        agent_name="authz agent",
    )
    out = links.link_coverage(
        {"success": True, "report_id": "vuln-0001"}, [_authz("41")], agent_id=None, agent_name=None
    )
    assert "coverage_closed" not in out
    assert _outcome(entry_id) == "ruled_out"
    moved = update_coverage_entry(
        entry_id=entry_id,
        outcome="reported",
        evidence="x",
        agent_id=None,
        agent_name=None,
        expected_outcome="needs_follow_up",
    )
    assert moved["success"] is False


def test_pending_callback_tags_open_one_row_and_a_later_hit_closes_it() -> None:
    first = links.link_coverage(
        {"success": True, "report_id": "vuln-0002"},
        [_oast("ssrf-a", "no_hits"), _oast("ssrf-b", "no_hits")],
        agent_id="a3",
        agent_name="ssrf agent",
    )
    [entry_id] = first["coverage_opened"]
    row = next(e for e in get_coverage_entries() if e["entry_id"] == entry_id)
    assert row["surface"] == "report vuln-0002"
    assert "ssrf-a, ssrf-b" in row["evidence"]

    again = links.link_coverage(
        {"success": True, "report_id": "vuln-0002"},
        [_oast("ssrf-a", "no_hits")],
        agent_id="a3",
        agent_name="ssrf agent",
    )
    assert "coverage_opened" not in again
    assert len(get_coverage_entries()) == 1

    later = links.link_coverage(
        {"success": True, "report_id": "vuln-0002"},
        [_oast("ssrf-b", "verified")],
        agent_id="a3",
        agent_name="ssrf agent",
    )
    assert later["coverage_closed"] == [entry_id]
    assert _outcome(entry_id) == "reported"


@pytest.mark.parametrize(
    "items",
    [
        [_oast("t1", "check_unavailable")],
        [_oast("t1", "verified"), _oast("t2", "no_hits")],
    ],
)
def test_no_row_for_a_sandbox_hiccup_or_an_already_proven_finding(
    items: list[dict[str, Any]],
) -> None:
    out = links.link_coverage(
        {"success": True, "report_id": "vuln-0002"}, items, agent_id=None, agent_name=None
    )
    assert "coverage_opened" not in out
    assert find_coverage_entry("report vuln-0002", links.OAST_RISK_AREA) is None


async def test_proving_replay_is_added_after_the_agents_ids() -> None:
    async def known(ids: list[str]) -> set[str]:
        return set(ids)

    merged = await links.with_replay_exchanges(["5"], [_authz("41")], cap=10, known_ids=known)
    assert merged == ["5", "901"]


async def test_replays_the_proxy_no_longer_knows_or_cannot_confirm_are_left_out() -> None:
    async def unknown(_ids: list[str]) -> set[str]:
        return set()

    async def down(_ids: list[str]) -> set[str]:
        raise TimeoutError

    assert await links.with_replay_exchanges([], [_authz("41")], cap=10, known_ids=unknown) is None
    assert await links.with_replay_exchanges([], [_authz("41")], cap=10, known_ids=down) is None


async def test_replays_never_push_out_the_agents_ids_or_exceed_the_cap() -> None:
    async def known(ids: list[str]) -> set[str]:
        return set(ids)

    full = [str(i) for i in range(10)]
    assert await links.with_replay_exchanges(full, [_authz("41")], cap=10, known_ids=known) is None
    assert (
        await links.with_replay_exchanges(["901"], [_authz("41")], cap=10, known_ids=known) is None
    )
    unverified = [_authz("41", verified=False)]
    assert await links.with_replay_exchanges([], unverified, cap=10, known_ids=known) is None
