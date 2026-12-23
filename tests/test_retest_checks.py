"""A re-test repeats the fixed checks of the earlier scan and compares them."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.checks import fixed_checks_wanted, ports, web
from strix.core.checks.compare import compare, read_earlier
from strix.core.checks.findings import REPORTER
from strix.core.checks.tls import TLS
from strix.core.retest import (
    build_retest_document,
    load_retest_source,
    render_retest_markdown,
    retest_scan_config,
)
from strix.interface.web.retest import retest_rows
from strix.report.docx_report import _retest_context
from strix.report.state import ReportState
from strix.tools.coverage import tools as coverage
from strix.tools.retest.tools import (
    configure_retest_ledger,
    get_retest_results,
    record_result,
)
from tests.test_fixed_checks import (
    SAFE,
    SITE,
    Reports,
    Session,
    _clean,  # noqa: F401 - fixture
    answer,
    answers,
    checks_for,
    tls_output,
)


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

HTML = ["Content-Type", "text/html"]
BAD_PAGE = answer(headers=[HTML, ["Set-Cookie", "sid=1"]])
BAD = {
    "page": BAD_PAGE,
    "/.env": answer(body="DB_PASSWORD=topsecret\n"),
    "foreign": answer(
        headers=[
            ["Access-Control-Allow-Origin", web.FOREIGN_ORIGIN],
            ["Access-Control-Allow-Credentials", "true"],
        ]
    ),
    "http": answer(200, [HTML]),
}
BAD_TLS = {"TLS1": "offered", "cert_expirationStatus": "expired"}


@pytest.fixture(autouse=True)
def _ledger(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(ports, "is_this_computer", lambda _host: False)
    configure_retest_ledger(None, [])
    yield
    configure_retest_ledger(None, [])


async def scan(
    run_dir: Path,
    site: dict[str, Any] | None = None,
    tls: dict[str, str] | None = None,
    **options: Any,
) -> tuple[Reports, str]:
    """Run the checks to their end; returns what was filed and what the root agent read."""
    run_dir.mkdir(exist_ok=True)
    reports = Reports()
    session = Session(lambda: json.dumps(answers(**(site or {}))), tls_output(**(tls or {})))
    checks = checks_for(run_dir, session, reports, **options)
    checks.start()
    text = [await checks.brief(5)]

    async def send(message: str) -> None:
        text.append(message)

    await checks.deliver_to(send)
    assert await checks.settle(5)
    (run_dir / "vulnerabilities.json").write_text(json.dumps(reports.vulnerability_reports))
    return reports, "\n".join(text)


async def retest(tmp_path: Path, *now: Any, **options: Any) -> tuple[Reports, str, dict[str, Any]]:
    """Re-test ``tmp_path/first``; also returns the status of every problem."""
    source = load_retest_source(tmp_path / "first")
    assert source.checks is not None
    configure_retest_ledger(None, [finding["id"] for finding in source.findings])
    reports, text = await scan(tmp_path / "second", *now, earlier=source.checks, **options)
    stored = json.loads((tmp_path / "second" / "checks.json").read_text())
    rows = stored["comparison"]["items"]
    assert reports.retest_checks == rows
    return (
        reports,
        text,
        {
            row["item"].removeprefix(f"{SITE}: ").removesuffix(" (missing)"): row["status"]
            for row in rows
        },
    )


async def test_everything_fixed_settles_the_findings_without_an_agent(tmp_path: Path) -> None:
    first, _ = await scan(tmp_path / "first", BAD, BAD_TLS)
    assert len(first.vulnerability_reports) == 4
    coverage._coverage_storage.clear()
    fixed_cookie = answer(headers=[*SAFE, ["Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"]])
    second, text, status = await retest(tmp_path, {"page": fixed_cookie})
    assert set(status.values()) == {"fixed"}
    assert {"TLS 1.0", "cookie sid is set without secure", "a foreign origin is allowed"} <= set(
        status
    )
    assert second.vulnerability_reports == []
    results = get_retest_results()
    assert {entry["status"] for entry in results.values()} == {"fixed"}
    assert len(results) == 4
    assert {entry["agent_name"] for entry in results.values()} == {REPORTER}
    assert "vuln-0001: fixed, verdict recorded" in text
    # A re-test leaves no rows an agent has to close.
    assert coverage.get_coverage_entries() == []


async def test_an_unchanged_site_confirms_the_findings_again(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD, BAD_TLS)
    second, text, status = await retest(tmp_path, BAD, BAD_TLS)
    assert set(status.values()) == {"unchanged"}
    new_ids = {report["id"] for report in second.vulnerability_reports}
    results = get_retest_results().values()
    assert {entry["status"] for entry in results} == {"still_vulnerable"}
    assert {entry["new_report_id"] for entry in results} == new_ids
    assert "to confirm" not in text
    assert "topsecret" not in text


async def test_a_partly_fixed_cookie_and_a_new_problem(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"page": answer(headers=[*SAFE, ["Set-Cookie", "sid=1"]])})
    # Nothing was filed, so the source needs any finding.
    (tmp_path / "first" / "vulnerabilities.json").write_text('[{"id": "x", "title": "X"}]')
    page = answer(headers=[*SAFE[:1], *SAFE[2:], ["Set-Cookie", "sid=1; Secure"]])
    second, text, status = await retest(tmp_path, {"page": page})
    assert status == {
        "cookie sid is set without secure": "fixed",
        "cookie sid is set without httponly": "unchanged",
        "cookie sid is set without samesite": "unchanged",
        "x-content-type-options": "new",
    }
    assert len(second.vulnerability_reports) == 1
    assert "filed in this scan as vuln-0001, do not file it again" in text


async def test_what_is_gone_is_not_called_fixed(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD)
    page = answer(headers=[["Content-Type", "application/json"], *SAFE[1:2], *SAFE[4:]])
    closed = {"error": "ConnectionRefusedError"}
    _, _, status = await retest(tmp_path, {"page": page, "http": closed})
    assert status["cookie sid is set without secure"] == "gone"
    assert status["content-security-policy"] == "gone"
    assert status["x-content-type-options"] == "fixed"
    assert status["http://shop.example.com/ answers 200"] == "gone"
    assert {e["status"] for e in get_retest_results().values()} == {"not_reproducible"}


@pytest.mark.parametrize(
    "site",
    [
        {"page": answer(403)},
        {"page": answer(503)},
        {"page": {"error": "TimeoutError"}},
        {"page": answer(404)},
        {"page": answer(406)},
        dict.fromkeys(BAD, answer(301, [["Location", "https://other.example/"]])),
    ],
)
async def test_a_blocked_retest_never_says_fixed(tmp_path: Path, site: dict[str, Any]) -> None:
    # The port 80 answers on its own and is not part of this.
    await scan(tmp_path / "first", {**BAD, "http": answers()[-1]})
    _, text, status = await retest(tmp_path, {**site, "http": answers()[-1]})
    assert set(status.values()) == {"not_compared"}
    assert get_retest_results() == {}
    assert "vuln-0001: not settled by the checks" in text


async def test_an_aborted_tls_test_never_says_fixed(tmp_path: Path) -> None:
    await scan(tmp_path / "first", None, BAD_TLS)
    _, text, status = await retest(tmp_path, None, {"scanTime": "Scan interrupted"})
    assert set(status.values()) == {"not_compared"}
    assert "its check still runs" in text
    assert text.count("not settled by the checks") == 2


async def test_another_target_is_not_compared(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD, BAD_TLS)
    session_urls = ["https://staging.example.com/"]
    source = load_retest_source(tmp_path / "first")
    configure_retest_ledger(None, [finding["id"] for finding in source.findings])
    _, text = await scan(tmp_path / "second", earlier=source.checks, urls=session_urls)
    items = json.loads((tmp_path / "second" / "checks.json").read_text())["comparison"]["items"]
    assert {row["status"] for row in items} == {"not_compared"}
    assert text.count("not settled by the checks") == 4


async def test_the_verdict_of_an_agent_stays(tmp_path: Path) -> None:
    await scan(tmp_path / "first", None, BAD_TLS)
    source = load_retest_source(tmp_path / "first")
    configure_retest_ledger(None, [finding["id"] for finding in source.findings])
    assert record_result("vuln-0001", "inconclusive", "seen by hand", agent_name="A")["success"]
    await scan(tmp_path / "second", earlier=source.checks)
    assert get_retest_results()["vuln-0001"]["status"] == "inconclusive"


async def test_the_depth_of_the_earlier_scan_counts(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD, mode="standard")
    await retest(tmp_path, BAD, mode="deep")
    stored = json.loads((tmp_path / "second" / "checks.json").read_text())
    assert stored["settings"]["mode"] == "standard"


async def test_a_retest_can_be_retested(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD, BAD_TLS)
    await retest(tmp_path, BAD, BAD_TLS)
    (tmp_path / "second").rename(tmp_path / "third")
    (tmp_path / "first").rename(tmp_path / "old")
    (tmp_path / "third").rename(tmp_path / "first")
    _, _, status = await retest(tmp_path)
    assert "fixed" in status.values()
    assert "unchanged" not in status.values()


async def test_a_resumed_retest_says_nothing_twice(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD, BAD_TLS)
    await retest(tmp_path, BAD, BAD_TLS)
    source = load_retest_source(tmp_path / "first")
    _, text = await scan(tmp_path / "second", BAD, BAD_TLS, earlier=source.checks)
    assert text.strip() == ""


def _tls(status: str = "done", leads: list[str] | None = None, **seen: str) -> web.CheckResult:
    return web.CheckResult(TLS, SITE, status=status, leads=leads or [], observations=seen)


@pytest.mark.parametrize(
    ("change", "now", "expected"),
    [
        ({}, {}, "fixed"),
        ({"image": "other"}, {}, "not_compared"),
        ({"rules": {"AO-TLS": 0}}, {}, "not_compared"),
        ({}, {"ROBOT": "could not be tested"}, "not_compared"),
    ],
)
def test_a_weakness_counts_as_fixed_only_under_equal_conditions(
    change: dict[str, Any], now: dict[str, str], expected: str
) -> None:
    settings = {"mode": "standard", "image": "image", "rate_limited": False}
    before = _tls(leads=["ROBOT: vulnerable"]).to_json()
    earlier = {
        "settings": {**settings, "image": change.get("image", "image")},
        "rules": change.get("rules", {"AO-TLS": 1}),
        "checks": [before],
    }
    [row] = compare(earlier, [_tls(**now)], settings)
    assert row["status"] == expected


def test_a_problem_the_earlier_scan_could_not_see_is_not_new() -> None:
    settings = {"mode": "quick", "image": "image", "rate_limited": False}
    earlier = {
        "settings": settings,
        "rules": {"AO-TLS": 1},
        "checks": [_tls("partial").to_json()],
    }
    [row] = compare(earlier, [_tls(leads=["ROBOT: vulnerable"])], settings)
    assert (row["status"], row["seen"]) == ("not_compared", "yes")


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "[]",
        "[" * 100_000,
        '{"settings": {"mode": "x", "image": ""}, "checks": []}',
        '{"settings": {"mode": "quick", "image": "i"}, "checks": 5}',
        '{"settings": {"mode": "quick", "image": "i"}, "checks": [1]}',
        '{"settings": {"mode": "quick", "image": "i"}, "checks": [{"id": []}]}',
    ],
)
def test_a_damaged_file_only_ends_the_comparison(tmp_path: Path, stored: str) -> None:
    (tmp_path / "checks.json").write_text(stored)
    assert read_earlier(tmp_path, []) is None


async def test_a_finding_an_agent_worked_on_stays_with_the_agents(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"page": BAD_PAGE})
    path = tmp_path / "first" / "vulnerabilities.json"
    [finding] = json.loads(path.read_text())
    assert (load_retest_source(path).checks or {})["reports"] == {"headers": "vuln-0001"}
    path.write_text(json.dumps([{**finding, "update_history": [{"agent_name": "Web agent"}]}]))
    assert (load_retest_source(path).checks or {})["reports"] == {}


async def test_which_retests_run_them(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD)
    source = load_retest_source(tmp_path / "first")
    config = {"check_plan": "new", "retest": retest_scan_config(source)}
    assert fixed_checks_wanted(config)
    assert not fixed_checks_wanted({**config, "check_plan": "classic"})
    (tmp_path / "first" / "checks.json").unlink()
    config["retest"] = retest_scan_config(load_retest_source(tmp_path / "first"))
    assert not fixed_checks_wanted(config)


async def test_reports_name_proven_results_and_the_page_all_of_them(tmp_path: Path) -> None:
    await scan(tmp_path / "first", BAD)
    page = answer(headers=[HTML, *SAFE[1:3], *SAFE[4:]])
    await retest(
        tmp_path, {"page": page, "http": {"error": "ConnectionRefusedError"}, "/.env": BAD["/.env"]}
    )
    rows = json.loads((tmp_path / "second" / "checks.json").read_text())["comparison"]["items"]
    source = load_retest_source(tmp_path / "first")
    config = retest_scan_config(source)
    document = build_retest_document(config, get_retest_results(), rows)
    assert document is not None
    assert document["checks"]["summary"]["unchanged"] > 0
    report = render_retest_markdown(document)
    assert f"| security headers | {SITE}: content-security-policy (missing) | unchanged |" in report
    assert "no longer present" in report
    assert ".env" not in report.partition("## Basic Checks")[2]
    assert "not compared" not in report
    context = _retest_context(document)
    assert context is not None
    assert {"check", "item", "status"} == set(context["checks"][0])

    state = ReportState("run", run_dir=tmp_path / "state")
    state.scan_config, state.retest_checks = {"retest": config}, rows
    shown = [row for row in retest_rows(state) if row.get("kind") == "check"]
    assert len(shown) == len(rows)
    assert (state._retest_document() or {})["checks"]["items"] == rows


async def test_a_port_that_gives_no_answer_in_time_proves_nothing(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"http": BAD["http"]})
    _, _, status = await retest(tmp_path, {"http": {"error": "TimeoutError"}})
    assert set(status.values()) == {"not_compared"}


async def test_a_protocol_that_could_not_be_tested_is_not_fixed(tmp_path: Path) -> None:
    await scan(tmp_path / "first", None, {"TLS1": "offered"})
    unknown = {"TLS1": "not tested due to lack of local support"}
    _, _, status = await retest(tmp_path, None, unknown)
    assert status == {"TLS 1.0": "not_compared"}


async def test_certificate_problems_of_a_local_target_need_a_measurement(tmp_path: Path) -> None:
    local = {"urls": ["https://shop.test/"]}
    bad = {**BAD_TLS, "cert_chain_of_trust": "failed (self signed)", "cert_trust": "does not match"}
    await scan(tmp_path / "first", None, bad, **local)
    # Empty texts, as when testssl could not read the certificate.
    unread = dict.fromkeys(("cert_expirationStatus", "cert_chain_of_trust", "cert_trust"), "")
    _, _, status = await retest(tmp_path, None, unread, **local)
    certificate = {name: value for name, value in status.items() if "certificate" in name}
    assert len(certificate) == 3
    assert set(certificate.values()) == {"not_compared"}


async def test_an_open_cors_rule_is_not_a_fix_of_a_reflected_origin(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"foreign": BAD["foreign"]})
    (tmp_path / "first" / "vulnerabilities.json").write_text('[{"id": "x", "title": "X"}]')
    star = answer(headers=[["Access-Control-Allow-Origin", "*"]])
    _, _, status = await retest(tmp_path, {"foreign": star})
    assert status == {
        "a foreign origin is allowed": "not_compared",
        "a foreign origin is allowed with credentials": "fixed",
    }


async def test_a_cookie_set_twice_counts_with_its_unsafe_time(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"page": BAD_PAGE})
    safe = ["Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"]
    page = {**answer(headers=[*SAFE, safe]), "hops": [[["Set-Cookie", "sid=0"]]]}
    _, _, status = await retest(tmp_path, {"page": page})
    assert status["cookie sid is set without secure"] == "unchanged"


async def test_the_root_agent_hears_of_a_finding_filed_beside_an_agents_one(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"page": BAD_PAGE})
    path = tmp_path / "first" / "vulnerabilities.json"
    [finding] = json.loads(path.read_text())
    path.write_text(json.dumps([{**finding, "update_history": [{"agent_name": "Web agent"}]}]))
    _, text, _ = await retest(tmp_path, {"page": BAD_PAGE})
    assert get_retest_results() == {}
    assert "filed in this scan as vuln-0001, do not file it again" in text


async def test_many_new_problems_fit_into_the_message(tmp_path: Path) -> None:
    await scan(tmp_path / "first", {"page": BAD_PAGE})
    many = [["Set-Cookie", f"c{number}=1"] for number in range(45)]
    _, text, _ = await retest(
        tmp_path, {"page": answer(headers=[HTML, *many]), "/.env": BAD["/.env"]}
    )
    assert ".env" in text
    assert "more" not in text


def test_a_damaged_history_does_not_stop_the_start(tmp_path: Path) -> None:
    finding = {"id": "v", "title": "T", "agent_name": REPORTER, "update_history": 5}
    (tmp_path / "vulnerabilities.json").write_text(json.dumps([finding]))
    stored = {
        "settings": {"mode": "quick", "image": "i"},
        "checks": [_tls().to_json()],
        "filed": {"headers": {"report_id": "v"}},
    }
    (tmp_path / "checks.json").write_text(json.dumps(stored))
    assert (load_retest_source(tmp_path).checks or {})["reports"] == {}
