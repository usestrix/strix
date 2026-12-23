"""--fresh-rules: the newest rules for one scan, or those of the image with a message."""

from __future__ import annotations

import asyncio
import io
import json
import re
import tarfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self

import pytest
import requests

from strix.core.checks import fresh_rules, nuclei
from strix.core.checks.fresh_rules import FreshRules, fetch_fresh_rules
from strix.report.html_report import render_html_report
from strix.report.state import ReportState
from tests.test_fixed_checks import (
    SITE,
    Reports,
    Session,
    _clean,  # noqa: F401 - fixture
    answers,
    checks_for,
)


ID, ENTRY = next(iter(nuclei.templates_for("quick").items()))
OTHER = list(nuclei.templates_for("quick").items())[1]
GOOD = """id: {id}
info: {{name: A, severity: high, tags: exposure}}
http:
  - method: GET
    path: ["{{{{BaseURL}}}}/a"]
    matchers: [{{type: status, status: [200]}}]
"""
LIBRARIES = json.dumps({f"lib{n}": {"extractors": {"uri": []}} for n in range(50)}).encode()
NEWEST = {"date": "2027-01-02", "nuclei_templates": "11.0.0", "retire": "sha256:1"}


def load_fresh_rules() -> FreshRules:
    return fresh_rules.load_fresh_rules(threading.Event())


def release(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            member = tarfile.TarInfo(f"nuclei-templates-11.0.0/{name}")
            member.size = len(text)
            archive.addfile(member, io.BytesIO(text.encode()))
    return buffer.getvalue()


class Reply:
    def __init__(self, content: bytes = b"", location: str = "") -> None:
        self.content, self.is_redirect = content, bool(location)
        self.headers = {"Location": location}

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None: ...

    def raise_for_status(self) -> None: ...

    def iter_content(self, _size: int) -> list[bytes]:
        return [self.content]


@pytest.fixture
def web(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    files = {ENTRY["path"]: GOOD.format(id=ID), "http/cves/new.yaml": GOOD.format(id="new")}
    pages: dict[str, Any] = {
        "releases/latest": Reply(b'{"tag_name": "v11.0.0"}'),
        "v11.0.0.tar.gz": Reply(release(files)),
        "jsrepository-v5.json": Reply(LIBRARIES),
    }

    def get(url: str, *, auth: Any, **_: Any) -> Reply:
        assert auth("request") == "request"  # never a login from ~/.netrc
        page = next(page for end, page in pages.items() if url.endswith(end))
        if isinstance(page, Exception):
            raise page
        return page  # type: ignore[no-any-return]

    monkeypatch.setattr(fresh_rules.requests, "get", get)
    monkeypatch.setattr(fresh_rules, "_LEAST_TEMPLATES", 0.001)
    return pages


@pytest.mark.usefixtures("web")
def test_only_approved_templates_of_the_release_are_taken() -> None:
    rules = load_fresh_rules()
    assert not rules.problem
    assert rules.rule_sets["nuclei_templates"] == "11.0.0"
    assert list(rules.templates) == [ID]
    [file] = rules.sandbox_files()
    with tarfile.open(fileobj=io.BytesIO(file["content"])) as archive:
        assert archive.getnames() == [
            f"nuclei-templates/{ENTRY['path']}",
            "retire/jsrepository.json",
        ]


def test_an_approved_template_that_changed_for_the_worse_is_left_out(web: dict[str, Any]) -> None:
    path, bad = OTHER[1]["path"], GOOD.format(id=OTHER[0]).replace("GET", "DELETE")
    web["v11.0.0.tar.gz"] = Reply(release({ENTRY["path"]: GOOD.format(id=ID), path: bad}))
    assert list(load_fresh_rules().templates) == [ID]


@pytest.mark.parametrize(
    ("page", "content"),
    [
        ("releases/latest", requests.ConnectionError("offline")),
        ("releases/latest", Reply(b'{"tag_name": "../../x"}')),
        ("releases/latest", Reply(b"[]")),
        ("releases/latest", Reply(location="https://evil.example/latest")),
        ("releases/latest", Reply(location="http://github.com/latest")),
        ("releases/latest", Reply(location="/repos/releases/latest")),
        ("jsrepository-v5.json", Reply(b"<html>")),
        ("jsrepository-v5.json", Reply(b"{}")),
        ("jsrepository-v5.json", Reply(b'["x"]')),
        ("v11.0.0.tar.gz", Reply(b"no archive")),
        ("v11.0.0.tar.gz", Reply(release({ENTRY["path"]: GOOD.format(id=ID)})[:-30])),
        ("v11.0.0.tar.gz", Reply(release({"README.md": ""}))),
    ],
)
def test_a_problem_gives_no_rules_and_no_error(
    web: dict[str, Any], page: str, content: Any
) -> None:
    web[page] = content
    rules = load_fresh_rules()
    assert rules.problem
    assert not rules.sandbox_files()


@pytest.mark.usefixtures("web")
def test_sizes_are_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fresh_rules, "_MAX_UNPACKED", 100)
    assert load_fresh_rules().problem


def test_long_names_count_towards_the_limit(
    web: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    web["v11.0.0.tar.gz"] = Reply(release({"a" * 3_000_000: "", ENTRY["path"]: GOOD.format(id=ID)}))
    assert not load_fresh_rules().problem
    monkeypatch.setattr(fresh_rules, "_MAX_UNPACKED", 2_000_000)
    assert load_fresh_rules().problem == "ValueError"


def test_too_few_templates_are_a_problem(
    web: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert web
    monkeypatch.setattr(fresh_rules, "_LEAST_TEMPLATES", 0.8)
    assert load_fresh_rules().problem == "ValueError"


async def test_a_cancelled_scan_does_not_wait_for_the_download(web: dict[str, Any]) -> None:
    ended = threading.Event()

    class Slow(Reply):
        def iter_content(self, _size: int) -> Any:
            for _ in range(500):
                time.sleep(0.01)
                yield b" "

        def __exit__(self, *_: object) -> None:
            ended.set()

    web["releases/latest"] = Slow()
    task = asyncio.create_task(fetch_fresh_rules())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await asyncio.to_thread(ended.wait, 1)


class FreshSession(Session):
    code = 0

    async def exec(self, *argv: str, **more: Any) -> Any:
        if "rules.tar" in argv[-1]:
            self.calls.append(argv[-1])
            return SimpleNamespace(stdout=b"", stderr=b"", exit_code=self.code)
        return await super().exec(*argv, **more)


async def _scan(tmp_path: Path, fresh: FreshRules, code: int = 0) -> tuple[Reports, list[str], Any]:
    session, reports = FreshSession(lambda: json.dumps(answers())), Reports()
    session.code = code
    checks = checks_for(tmp_path, session, reports, fresh=fresh)
    checks.start()
    assert await checks.settle(5)
    stored = json.loads((tmp_path / "checks.json").read_text())
    calls = [call for call in session.calls if "nuclei -u" in call]
    assert all(SITE in call for call in calls)
    return reports, calls, stored


async def test_a_scan_uses_the_newest_rules(tmp_path: Path) -> None:
    fresh = FreshRules(NEWEST, {ID: ENTRY}, b"archive")
    reports, [call], stored = await _scan(tmp_path, fresh)
    assert f"/tmp/amberowl-rules/nuclei-templates/{ENTRY['path']}" in call  # noqa: S108
    assert "/opt/amberowl-rules" not in call
    assert stored["rule_sets"] == NEWEST
    assert reports.check_rules == (NEWEST, "")
    [result] = [entry for entry in stored["checks"] if entry["id"] == nuclei.NUCLEI.id]
    # The other templates of the list are not in this release: never shown as clean.
    assert result["status"] == "partial"
    missing = len(nuclei.templates_for("quick")) - 1
    assert result["reason"] == f"{missing} templates are missing in the newest rules"


@pytest.mark.parametrize(
    ("fresh", "code", "problem"),
    [
        (FreshRules({}, {}, problem="ConnectionError"), 0, "ConnectionError"),
        (FreshRules(NEWEST, {ID: ENTRY}, b"archive"), 1, "they did not reach the sandbox"),
    ],
)
async def test_without_them_it_uses_those_of_the_image(
    tmp_path: Path, fresh: FreshRules, code: int, problem: str
) -> None:
    reports, calls, stored = await _scan(tmp_path, fresh, code)
    assert calls
    assert all("/opt/amberowl-rules/nuclei-templates/" in call for call in calls)
    assert stored["rule_sets"]["nuclei_templates"] == nuclei.version()
    assert reports.check_rules[1] == problem


def test_the_report_names_the_day_of_the_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState("rules")
    state.record_check_rules({"date": "2026-12-23"}, "ConnectionError")
    assert "ConnectionError" in state.run_record["check_rules"]["note"]
    text = render_html_report(state.get_run_dir())
    later = ReportState("rules")
    later.hydrate_from_run_dir()
    assert later.run_record["check_rules"] == {"date": "2026-12-23"}
    assert "rules of the fixed checks from 2026-12-23" in text
    assert "ConnectionError" not in text


def test_the_image_and_the_list_name_the_same_rules() -> None:
    text = (Path(__file__).parents[1] / "containers/Dockerfile.fork").read_text(encoding="utf-8")
    stated = dict(re.findall(r"^ARG (RULES_DATE|NUCLEI_TEMPLATES_VERSION)=(.+)$", text, re.M))
    assert stated == {
        "RULES_DATE": nuclei.rules_date(),
        "NUCLEI_TEMPLATES_VERSION": nuclei.version(),
    }
