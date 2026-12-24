"""Known flaws in dependencies and secrets in source code, without an agent."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.checks import source, source_probe
from strix.core.checks.compare import compare, read_earlier, stored_result
from strix.core.checks.source import DEPENDENCIES, SECRETS
from tests.test_fixed_checks import (
    SITE,
    Reports,
    Session,
    _clean,  # noqa: F401 - fixture
    answers,
    checks_for,
    tls_output,
)


if TYPE_CHECKING:
    from strix.core.checks.web import CheckResult

ASSET = "source:shop"
FLAW = {
    "file": "package-lock.json",
    "package": "lodash",
    "version": "4.17.15",
    "id": "CVE-2020-8203",
    "severity": "HIGH",
    "fixed": "4.17.19",
    "relation": "direct",
}
TOKEN = {"rule": "github-pat", "file": "sub/token.js", "line": 3, "commit": ""}


def dependencies(*hits: dict[str, Any], state: str = "2026-12-01", **more: Any) -> dict[str, Any]:
    packages: dict[str, list[str]] = {"react": ["18.0.0"]}
    for found in hits:
        packages.setdefault(found["package"], []).append(found["version"])
    files = {"package-lock.json": {"type": "npm", "packages": packages}}
    known = {"state": state, "files": files, "hits": list(hits), "unread": [], "cut": False}
    return {**known, **more}


def secrets(*hits: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {"state": "8.30.1", "history": "read", "hits": list(hits), "cut": False, **more}


def judge(before: CheckResult, now: CheckResult) -> list[str]:
    old, new = stored_result(before.to_json()), stored_result(now.to_json())
    assert old is not None
    assert new is not None
    settings = {"mode": "quick"}
    earlier = {"checks": [old.to_json()], "rules": {old.spec.id: 1}, "settings": settings}
    return [row["status"] for row in compare(earlier, [new], settings)]


def flaws(found: dict[str, Any], earlier: CheckResult | None = None) -> CheckResult:
    return source.evaluate_dependencies(ASSET, json.dumps(found), earlier)[0]


def leaks(found: dict[str, Any]) -> CheckResult:
    return source.evaluate_secrets(ASSET, json.dumps(found))


def test_a_known_flaw_is_a_lead_and_never_a_finding() -> None:
    result = flaws(dependencies(FLAW, {**FLAW, "id": "CVE-2021-23337", "severity": "CRITICAL"}))
    assert (result.status, result.findings) == ("done", {})
    assert result.leads == [
        "critical: lodash 4.17.15 in package-lock.json, CVE-2021-23337, CVE-2020-8203"
    ]
    assert flaws(dependencies()).leads == []


def test_the_worst_flaws_are_the_ones_an_agent_gets() -> None:
    low = [{**FLAW, "package": f"a{n:03}", "severity": "LOW"} for n in range(50)]
    result = flaws(dependencies(*low, {**FLAW, "package": "zz", "severity": "CRITICAL"}))
    assert len(result.leads) == source._MAX_LEADS
    assert any("zz" in lead for lead in result.leads)
    assert result.observations["known flaws"] == "51 in 51 packages"
    assert result.observations["full list"].endswith("shop-dependencies.json")


def test_what_trivy_could_not_read_is_never_clean() -> None:
    partly = flaws(dependencies(unread=["web/package.json"]))
    assert partly.leads == ["versions unknown, no lock file for: web/package.json"]
    nothing = flaws(dependencies(files={}, unread=["package.json"]))
    assert nothing.status == "partial"
    assert flaws(dependencies(files={})).status == "not_applicable"
    assert flaws(dependencies(FLAW, cut=True)).status == "partial"
    assert flaws({"error": "time limit reached"}).status == "failed"
    assert flaws({"skipped": "no database"}).status == "skipped"
    assert source.evaluate_dependencies(ASSET, "")[0].status == "failed"
    assert leaks({"error": "x"}).status == "failed"
    assert leaks(secrets(history="unreadable")).status == "partial"


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (dependencies(FLAW), "unchanged"),
        (dependencies(), "gone"),
        # Updated: trivy knows the new version and has nothing against it.
        ({"packages": {"lodash": ["4.17.21"]}, "state": "2026-12-01"}, "fixed"),
        ({"packages": {"lodash": ["4.17.21"]}, "state": "2026-12-20"}, "fixed"),
        ({"packages": {"lodash": ["4.17.21"]}, "state": "2026-11-01"}, "not_compared"),
        # Only the database changed.
        ({"packages": {"lodash": ["4.17.15"]}, "state": "2026-12-20"}, "not_compared"),
        (dependencies(files={}, unread=["package.json"]), "not_compared"),
        (dependencies(files={"go.mod": {"type": "gomod", "packages": {"x": ["1"]}}}), None),
    ],
)
def test_when_a_flaw_counts_as_fixed(now: dict[str, Any], expected: str | None) -> None:
    before = flaws(dependencies(FLAW))
    if "packages" in now:
        files = {"package-lock.json": {"type": "npm", "packages": now["packages"]}}
        now = dependencies(files=files, state=now["state"])
    assert judge(before, flaws(now, before)) == [expected or "not_compared"]


@pytest.mark.parametrize("versions", [["unknown"], ["4.17.21", "unknown"], []])
def test_a_version_nobody_can_read_is_no_fix(versions: list[str]) -> None:
    before = flaws(dependencies(FLAW))
    files = {"package-lock.json": {"type": "npm", "packages": {"lodash": versions}}}
    assert judge(before, flaws(dependencies(files=files), before)) == ["not_compared"]


@pytest.mark.parametrize("package", ["lodash", "@org/lodash"])
def test_a_removed_package_is_gone_whatever_its_folder_is_called(package: str) -> None:
    path = "packages/@org/my app/package-lock.json"
    files = {path: {"type": "npm", "packages": {package: ["4.17.15"], "x": ["1"]}}}
    hit = {**FLAW, "file": path, "package": package}
    before = flaws(dependencies(hit, files=files))
    left = {path: {"type": "npm", "packages": {"x": ["1"]}}}
    assert judge(before, flaws(dependencies(files=left), before)) == ["gone"]


def test_a_requirement_without_a_fixed_version_is_not_gone() -> None:
    files = {"requirements.txt": {"type": "pip", "packages": {"django": ["2.0"], "x": ["1"]}}}
    hit = {**FLAW, "file": "requirements.txt", "package": "django", "version": "2.0"}
    before = flaws(dependencies(hit, files=files))
    left = {"requirements.txt": {"type": "pip", "packages": {"x": ["1"]}}}
    assert judge(before, flaws(dependencies(files=left), before)) == ["not_compared"]


def test_one_of_two_versions_that_stays_is_no_fix() -> None:
    both = {"package-lock.json": {"type": "npm", "packages": {"lodash": ["4.17.15", "4.17.21"]}}}
    before = flaws(dependencies(FLAW, files=both))
    now = flaws(dependencies(files=both, state="2026-12-20"), before)
    assert judge(before, now) == ["not_compared"]


def test_a_flaw_is_new_only_with_the_same_database() -> None:
    before = flaws(dependencies())
    assert judge(before, flaws(dependencies(FLAW), before)) == ["new"]
    later = flaws(dependencies(FLAW, state="2026-12-20"), before)
    assert judge(before, later) == ["not_compared"]


def test_a_long_path_keeps_its_verdict_when_it_is_stored() -> None:
    paths = [f"{'deep/' * 60}{name}/package-lock.json" for name in ("one", "two")]
    files = {p: {"type": "npm", "packages": {"lodash": ["4.17.15"]}} for p in paths}
    hits = [{**FLAW, "file": path} for path in paths]
    before = flaws(dependencies(*hits, files=files))
    assert judge(before, flaws(dependencies(*hits, files=files), before)) == ["unchanged"] * 2
    updated = {p: {"type": "npm", "packages": {"lodash": ["4.17.21"]}} for p in paths}
    assert judge(before, flaws(dependencies(files=updated), before)) == ["fixed"] * 2


def test_a_removed_secret_is_never_called_fixed() -> None:
    before = leaks(secrets(TOKEN))
    assert before.leads == ["github-pat in sub/token.js, line 3"]
    assert judge(before, leaks(secrets())) == ["gone"]
    assert judge(before, leaks(secrets({**TOKEN, "line": 0, "commit": "abc"}))) == ["unchanged"]
    assert judge(before, leaks(secrets(history="no"))) == ["not_compared"]
    assert judge(before, leaks(secrets(state="9.0.0"))) == ["not_compared"]
    assert judge(before, leaks(secrets(history="shallow"))) == ["not_compared"]
    assert judge(leaks(secrets()), before) == ["new"]


def test_only_code_the_user_named_is_looked_at() -> None:
    def target(kind: str, name: str) -> dict[str, Any]:
        return {"type": kind, "details": {"workspace_subdir": name}}

    targets = [
        target("local_code", "shop"),
        target("repository", "api-2"),
        target("api_spec", "specs"),
        target("local_code", ".."),
        target("local_code", "../etc"),
        {"type": "web_application", "details": {"target_url": SITE}},
    ]
    assert source.folders(targets) == ["shop", "api-2"]


def _code_only(reports: Any, tmp_path: Path, session: Session, **options: Any) -> Any:
    return checks_for(tmp_path, session, reports, urls=[], folders=["shop"], **options)


def _session(*flaws_now: dict[str, Any]) -> Session:
    session = Session(lambda: json.dumps(answers()), tls_output())
    found = {"dependencies": dependencies(*flaws_now), "secrets": secrets(TOKEN)}
    session.source = found
    return session


async def test_a_scan_of_source_code_alone_runs_them(tmp_path: Path) -> None:
    session = _session(FLAW)
    checks = _code_only(Reports(), tmp_path, session)
    checks.start()
    brief = await checks.brief(5)
    assert "lodash" in brief
    assert "github-pat" in brief
    assert await checks.settle(5)
    assert session.calls[-1].endswith(f"rm -rf {source_probe.DATABASE_FOLDER}'")
    components = json.loads((tmp_path / "components.json").read_text())
    assert components[ASSET]["package-lock.json"]["packages"]["react"] == ["18.0.0"]
    again = _session(FLAW)
    resumed = _code_only(Reports(), tmp_path, again)
    resumed.start()
    assert await resumed.settle(5)
    assert not [call for call in again.calls if "source_probe" in call]


async def test_a_retest_of_source_code_alone_compares(tmp_path: Path) -> None:
    first = _code_only(Reports(), tmp_path, _session(FLAW))
    first.start()
    assert await first.settle(5)
    earlier = read_earlier(tmp_path, [])
    assert earlier is not None
    folder = tmp_path / "again"
    folder.mkdir()
    second = _code_only(Reports(), folder, _session(), earlier=earlier)
    second.start()
    assert await second.settle(5)
    items = json.loads((folder / "checks.json").read_text())["comparison"]["items"]
    assert sorted(row["status"] for row in items) == ["gone", "unchanged"]


async def test_a_website_with_its_code_gets_both(tmp_path: Path) -> None:
    session = _session()
    checks = checks_for(tmp_path, session, Reports(), folders=["shop"])
    checks.start()
    assert await checks.settle(5)
    stored = json.loads((tmp_path / "checks.json").read_text())["checks"]
    assert {e["asset"] for e in stored} == {SITE, ASSET}
    assert {e["id"] for e in stored if e["asset"] == ASSET} == {DEPENDENCIES.id, SECRETS.id}


async def test_slow_source_code_does_not_hold_up_the_website(tmp_path: Path) -> None:
    session, real = _session(), Session.exec

    async def slow(*argv: str, **options: Any) -> Any:
        if "source_probe" in argv[-1]:
            await asyncio.sleep(60)
        return await real(session, *argv, **options)

    session.exec = slow  # type: ignore[method-assign]
    checks = checks_for(tmp_path, session, Reports(), folders=["shop"])
    checks.start()
    await asyncio.wait_for(checks.brief(5), 5)
    for _ in range(200):
        if any("port_probe" in call for call in session.calls):
            break
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)
    await checks.stop()
    stored = json.loads((tmp_path / "checks.json").read_text())["checks"]
    assert {e["asset"] for e in stored if e["status"] == "failed"} == {ASSET}


async def test_a_stopped_scan_says_what_did_not_run(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    session = _session()
    session.source = {}
    checks = _code_only(Reports(), tmp_path, session)
    with caplog.at_level(logging.CRITICAL):
        checks.start()
        assert await checks.settle(5)
    stored = json.loads((tmp_path / "checks.json").read_text())["checks"]
    assert {entry["status"] for entry in stored} == {"failed"}


@pytest.fixture
def tools(tmp_path: Path) -> Path:
    if sys.platform == "win32" or not shutil.which("tar") or not shutil.which("git"):
        pytest.skip("the helper runs in the sandbox only")
    folder = tmp_path / "tools"
    folder.mkdir()
    return folder


def _tool(tools: Path, name: str, script: str) -> None:
    (tools / name).write_text(f"#!/bin/sh\n{script}")
    (tools / name).chmod(0o755)


def _run_helper(tools: Path, kind: str, code: Path, database: Path) -> dict[str, Any]:
    """Runs the real helper, with stand-ins for trivy and gitleaks in ``tools``."""
    [file] = source_probe.source_probe_files()
    probe = tools / "probe.py"
    probe.write_bytes(file["content"])
    argv = [sys.executable, probe, kind, code, "20", "yes", database]
    argv += [tools / "unpacked", tools / "result.json"]
    path = f"{tools}:{Path(str(shutil.which('git'))).parent}:/usr/bin:/bin"
    done = subprocess.run(argv, capture_output=True, check=True, env={"PATH": path})  # noqa: S603
    found: dict[str, Any] = json.loads(done.stdout)
    return found


def test_the_helper_names_what_has_no_versions(tmp_path: Path, tools: Path) -> None:
    code, database = tmp_path / "code", tmp_path / "database"
    for folder in (code / "web", code / "node_modules" / "x", code / "deep", database / "db"):
        folder.mkdir(parents=True)
    wanted = json.dumps({"dependencies": {"react": "^18"}})
    (code / "web" / "package.json").write_text(wanted)
    (code / "node_modules" / "x" / "package.json").write_text(wanted)
    (code / "package.json").write_text('{"scripts": {}}')
    (code / "deep" / "composer.json").write_text("[" * 200_000)
    (code / "app.csproj").write_text('<Project><PackageReference Include="A" /></Project>')
    (code / "requirements.txt").write_text("# tools\ndjango>=2.0\n")
    (database / "db" / "metadata.json").write_text('{"UpdatedAt": "2026-12-23T19:14:37.76Z"}')
    archive = tmp_path / "db.tar.gz"
    subprocess.run(["tar", "-czf", archive, "-C", database, "db"], check=True)  # noqa: S603, S607
    package = {"Name": "a", "Version": "git+https://user:pa@ss@reg.test/a.git?token=abc#v1"}
    lock = {"Class": "lang-pkgs", "Type": "npm", "Target": "package-lock.json"}
    (tools / "out.json").write_text(json.dumps({"Results": [{**lock, "Packages": [package]}]}))
    _tool(tools, "trivy", 'while [ "$1" != --output ]; do shift; done\ncp "${0%/*}/out.json" "$2"')
    found = _run_helper(tools, "dependencies", code, archive)
    unread = ["app.csproj", "requirements.txt", "deep/composer.json", "web/package.json"]
    assert found["unread"] == unread
    assert found["state"] == "2026-12-23T19:14:37"
    packages = found["files"]["package-lock.json"]["packages"]
    assert packages == {"a": ["git+https://reg.test/a.git"]}


@pytest.mark.parametrize("trick", ["none", "attributes", "command", "color", "replace"])
def test_a_repository_cannot_hide_its_history(tmp_path: Path, tools: Path, trick: str) -> None:
    code, marker = tmp_path / "code", tmp_path / "executed"

    def git(*argv: str) -> str:
        who = ["-c", "user.name=a", "-c", "user.email=a@b.test", "-c", "commit.gpgsign=false"]
        command = ["git", "-C", str(code), *who, *argv]
        return subprocess.run(  # noqa: S603
            command, capture_output=True, check=True, text=True, stdin=subprocess.DEVNULL
        ).stdout.strip()

    code.mkdir()
    git("init", "--quiet")
    for text in ("TOKEN\n", "nothing\n"):
        (code / "a.txt").write_text(text)
        git("add", ".")
        git("commit", "--quiet", "-m", "x")
    info = code / ".git" / "info"
    info.mkdir(exist_ok=True)
    if trick == "attributes":
        (info / "attributes").write_text("* -diff\n")
    elif trick == "command":
        (info / "attributes").write_text("* diff=x\n")
        git("config", "diff.x.textconv", f"touch '{marker}'; true")
    elif trick == "color":
        git("config", "color.ui", "always")
    elif trick == "replace":
        nothing = git("commit-tree", "-m", "x", git("mktree"))
        for commit in git("rev-list", "--all").split():
            git("replace", "-f", commit, nothing)
    hit = '[{"RuleID": "r", "File": "a.txt", "StartLine": 1, "Commit": "abc"}]'
    _tool(
        tools,
        "gitleaks",
        f"""[ "$1" = version ] && echo 1 && exit
mode=$1; for last; do :; done
while [ "$1" != --report-path ]; do shift; done
echo "[]" > "$2"
[ "$mode" = git ] || exit 0
git -C "$last" log -p --all | grep -q "^+TOKEN" && echo '{hit}' > "$2"
exit 0
""",
    )
    found = _run_helper(tools, "secrets", code, tmp_path)
    assert (found["history"], len(found["hits"])) == ("read", 1)
    assert not marker.exists()
