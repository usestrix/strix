"""Results of a re-test in the local web GUI."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.retest import RetestSource, retest_scan_config
from strix.interface.web.retest import retest_rows
from strix.tools.retest.tools import configure_retest_ledger, record_result
from tests.test_web_gui import _Gui, _until, gui  # noqa: F401 - fixture


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

EARLIER = [
    {
        "id": "vuln-0001",
        "title": "SQL injection",
        "severity": "high",
        "method": "GET",
        "endpoint": "/search?token=value7",
    },
    {"id": "vuln-0002", "title": "Open redirect", "severity": "low"},
]


@pytest.fixture(autouse=True)
def ledger() -> Iterator[None]:
    configure_retest_ledger(None, [finding["id"] for finding in EARLIER])
    yield
    configure_retest_ledger(None, [])


def _start(gui: _Gui) -> Any:  # noqa: F811
    state = gui.runtime.report_state
    assert state is not None
    state.scan_config = {"retest": retest_scan_config(RetestSource("earlier", EARLIER))}
    return state


def _items(message: dict[str, Any]) -> dict[str, dict[str, Any]]:
    body = message["payload"]
    if body.get("collection") != "retest":
        return {}
    items = [*body.get("items", []), *(o["item"] for o in body.get("operations", []))]
    return {item["id"]: item for item in items}


async def test_every_earlier_finding_is_shown_with_its_result(gui: _Gui) -> None:  # noqa: F811
    _start(gui)
    tab = await gui.tab()
    shown = _items(await _until(tab, lambda m: len(_items(m)) == 2))
    assert {row["status"] for row in shown.values()} == {"not_retested"}
    assert shown["vuln-0001"]["endpoint"] == "/search?token=***"

    assert record_result("vuln-0001", "still_vulnerable", "sleep(5) works", "vuln-0009")["success"]
    gui.runtime.controller.notify_changed()
    shown = _items(await _until(tab, lambda m: "vuln-0001" in _items(m)))
    row = shown["vuln-0001"]
    assert (row["status"], row["new_report_id"]) == ("still_vulnerable", "vuln-0009")
    assert row["evidence"] == "sleep(5) works"


async def test_a_changed_result_replaces_the_first_one(gui: _Gui) -> None:  # noqa: F811
    _start(gui)
    record_result("vuln-0002", "inconclusive", "timeout")
    tab = await gui.tab()
    await _until(tab, lambda m: _items(m).get("vuln-0002", {}).get("status") == "inconclusive")
    record_result("vuln-0002", "fixed", "the host is checked now")
    gui.runtime.controller.notify_changed()
    await _until(tab, lambda m: _items(m).get("vuln-0002", {}).get("status") == "fixed")


def test_secrets_in_the_evidence_are_hidden(gui: _Gui) -> None:  # noqa: F811
    jwt = f"eyJhbGciOiJIUzI1NiJ9.{'eyJzdWIiOiIxMjM0NTY3ODkwIn0'}.{'c2lnbmF0dXJlLXZhbHVl'}"
    record_result("vuln-0001", "still_vulnerable", f"sent {jwt} to /a?password=value8")
    text = json.dumps(retest_rows(_start(gui)))
    assert "still_vulnerable" in text
    assert jwt not in text
    assert "value8" not in text


def test_a_resumed_scan_keeps_its_results(gui: _Gui, tmp_path: Path) -> None:  # noqa: F811
    ids = [finding["id"] for finding in EARLIER]
    configure_retest_ledger(tmp_path, ids)
    record_result("vuln-0002", "fixed", "the host is checked now")
    configure_retest_ledger(tmp_path / "other", ids)
    state = _start(gui)
    assert {row["status"] for row in retest_rows(state)} == {"not_retested"}
    configure_retest_ledger(tmp_path, ids)
    assert [row["status"] for row in retest_rows(state)] == ["not_retested", "fixed"]


async def test_a_normal_scan_has_no_retest(gui: _Gui) -> None:  # noqa: F811
    assert gui.runtime.report_state is not None
    assert retest_rows(gui.runtime.report_state) == []
    assert retest_rows(None) == []
