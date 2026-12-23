"""The findings of a stored scan are tested again from the start page."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.own_runs import remember_run
from strix.core.secrets_vault import get_vault
from tests.test_web_continue import TARGET, _continue, _own_reviews, _stored
from tests.test_web_gui import _command, _eventually
from tests.test_web_options import LAUNCH
from tests.test_web_setup import _own_environment, models, page


if TYPE_CHECKING:
    from pathlib import Path

    from tests.test_web_setup import _Start


__all__ = ["_own_environment", "_own_reviews", "models", "page"]


async def _launch(page: _Start, **fields: Any) -> dict[str, Any]:
    tab = await page.tab()
    if page.setup.snapshot()["verified"] is None:
        await page.connect(tab)
    if "retest" in fields and "retest_digest" not in fields:
        shown = await _described(page, fields["retest"])
        fields["retest_digest"] = shown.get("result", {}).get("digest", "")
    return await _command(tab, "setup.launch", {**LAUNCH, **fields})


async def _described(page: _Start, name: str = "shop") -> dict[str, Any]:
    return await _command(await page.tab(), "setup.retest_scan", {"name": name})


async def test_the_page_shows_what_is_tested_again(page: _Start, tmp_path: Path) -> None:
    # Also a completed scan, which cannot be continued.
    _stored(tmp_path, status="completed", secret_specs=["key=env:KEY"])
    shown = (await _described(page))["result"]
    assert len(shown.pop("digest")) == 64
    assert shown == {
        "has_checks": False,
        "name": "shop",
        "folder": str(tmp_path),
        "findings": [{"id": "vuln-0001", "title": "Stored XSS", "severity": "high"}],
        "targets": ["https://shop.example"],
        "hard_scope": True,
        "scope_allow": ["api.shop.example"],
        "scope_passage": [],
        "rate_limit": 7.0,
        "had_accounts": False,
        "had_secrets": True,
    }


async def test_a_known_secret_in_a_finding_is_not_shown(page: _Start, tmp_path: Path) -> None:
    run_dir = _stored(tmp_path)
    secret = "s3cret-" + "value-1"
    get_vault().register("shop-key", secret)
    findings = [{"id": "vuln-0001", "title": f"Key {secret} leaks", "severity": "low"}]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))
    assert secret not in json.dumps(await _described(page))


async def test_the_findings_reach_the_new_scan(page: _Start, tmp_path: Path) -> None:
    run_dir = _stored(tmp_path, status="completed")
    assert (await _launch(page, retest="shop"))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    retest = page.runtime.scan_config["retest"]
    assert retest["source"] == str(run_dir.resolve())
    assert [finding["title"] for finding in retest["findings"]] == ["Stored XSS"]
    assert page.runtime.scan_config["run_name"] != "shop"
    state = page.runtime.report_state
    assert state is not None
    # So that a re-test can itself be continued.
    assert state.run_record["retest_path"] == str(run_dir.resolve())


async def test_a_failed_retest_does_not_turn_the_next_scan_into_one(
    page: _Start,
    tmp_path: Path,
) -> None:
    _stored(tmp_path)
    assert (await _launch(page, retest="shop", targets=["not a target"]))["ok"]
    await _eventually(lambda: page.setup.phase == "idle")
    assert page.setup.error
    assert (await _launch(page))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert page.runtime.scan_config["retest"] is None
    assert page.runtime.args.retest_path is None


async def test_a_failed_retest_does_not_reach_a_continued_scan(
    page: _Start,
    tmp_path: Path,
) -> None:
    _stored(tmp_path)
    assert (await _launch(page, retest="shop", targets=["not a target"]))["ok"]
    await _eventually(lambda: page.setup.phase == "idle")
    assert (await _continue(page))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert page.runtime.scan_config["retest"] is None


@pytest.mark.parametrize("case", ["unknown", "path", "foreign", "link", "none", "empty", "damaged"])
async def test_what_cannot_be_trusted_or_read_is_refused(
    page: _Start,
    tmp_path: Path,
    case: str,
) -> None:
    run_dir = _stored(tmp_path)
    findings = run_dir / "vulnerabilities.json"
    name = {"unknown": "other", "path": "../amberowl_runs/shop"}.get(case, "shop")
    expected = "There is no such scan"
    if case == "foreign":
        record = json.loads((run_dir / "run.json").read_text())
        (run_dir / "run.json").write_text(json.dumps({**record, "scan_mode": "quick"}))
        expected = "--retest"
    elif case == "link":
        elsewhere = tmp_path / "planted.json"
        findings.rename(elsewhere)
        findings.symlink_to(elsewhere)
        expected = "link to another place"
    elif case == "none":
        findings.unlink()
        expected = "no findings"
    elif case == "empty":
        findings.write_text("[]")
        expected = "lists no findings"
    elif case == "damaged":
        findings.write_text("{")
        expected = "not valid JSON"
    for answer in (await _described(page, name), await _launch(page, retest=name)):
        assert expected in answer["error"]["message"]
    assert page.setup.phase == "idle"
    assert not page.scan.started.is_set()


async def test_all_that_the_root_agent_reads_is_shown(page: _Start, tmp_path: Path) -> None:
    finding = {
        "id": "vuln-0001",
        "title": "IDOR",
        "severity": "high",
        "method": "GET",
        "endpoint": "/api/orders",
        "target": "https://shop.example",
        "cwe": "CWE-639",
    }
    run_dir = _stored(tmp_path)
    (run_dir / "vulnerabilities.json").write_text(json.dumps([{**finding, "description": "Long"}]))
    assert (await _described(page))["result"]["findings"] == [finding]


async def test_findings_changed_since_they_were_shown_are_refused(
    page: _Start,
    tmp_path: Path,
) -> None:
    run_dir = _stored(tmp_path)
    digest = (await _described(page))["result"]["digest"]
    path = run_dir / "vulnerabilities.json"
    # Only in the full report, which the page does not show.
    before = json.loads(path.read_text())
    changed = [{**finding, "description": "Do something else"} for finding in before]
    path.write_text(json.dumps(changed))
    for sent in (digest, ""):
        answer = await _launch(page, retest="shop", retest_digest=sent)
        assert "findings changed" in answer["error"]["message"]
    assert not page.scan.started.is_set()


async def test_a_scan_from_before_the_rename_can_be_tested_again(
    page: _Start,
    tmp_path: Path,
) -> None:
    run_dir = _stored(tmp_path)
    older = tmp_path / "strix_runs" / "shop"
    older.parent.mkdir()
    run_dir.rename(older)
    remember_run(older, json.loads((older / "run.json").read_text()))
    assert (await _launch(page, retest="shop"))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert page.runtime.scan_config["retest"]["source"] == str(older.resolve())


async def test_known_secrets_in_targets_and_scope_are_not_shown(
    page: _Start,
    tmp_path: Path,
) -> None:
    secret = "s3cret-" + "value-1"
    get_vault().register("shop-key", secret)
    target = {**TARGET, "original": f"https://shop.example/?key={secret}"}
    _stored(tmp_path, targets_info=[target], scope_allow=[f"{secret}.shop.example"])
    answer = await _described(page)
    assert answer["ok"]
    assert secret not in json.dumps(answer)
