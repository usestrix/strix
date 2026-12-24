"""What each scan depth asks the fixed checks for, and what changes with a level."""

from __future__ import annotations

import json
import shlex
import sys
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.checks import levels as check_levels
from strix.core.checks import nuclei, paths, ports
from strix.core.checks.compare import read_earlier
from strix.core.checks.source import SOURCE_PROBE_PATH
from strix.interface.cli_args import parse_arguments
from strix.tools.coverage import tools as coverage
from strix.tools.coverage.baseline import seed_baseline_coverage
from tests.test_fixed_checks import (
    PORT_PROBE_PATH,
    SITE,
    Reports,
    Session,
    _clean,  # noqa: F401 - fixture
    answers,
    asked_ports,
    checks_for,
    tls_output,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ports, "is_this_computer", lambda _host: False)


async def asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **options: Any) -> dict[str, Any]:
    """Run the checks and return what they asked the sandbox for."""
    search: list[float] = []
    original = paths.run

    async def run(*args: Any, seconds: float, **more: Any) -> Any:
        search.append(seconds)
        return await original(*args, seconds=seconds, **more)

    monkeypatch.setattr(paths, "run", run)
    session = Session(lambda: json.dumps(answers()), tls_output())
    session.source = {"dependencies": {}, "secrets": {}}
    checks = checks_for(tmp_path, session, Reports(), folders=["app"], **options)
    checks.start()
    assert await checks.settle(10)
    found: dict[str, Any] = {"templates": 0, "lists": 0, "search": round(sum(search))}
    for call in session.calls:
        argv = shlex.split(shlex.split(call)[-1]) if " " in call else [call]
        if "testssl" in call:
            found["tls"] = tuple(argv[4:6])
        elif PORT_PROBE_PATH in argv:
            found.setdefault("ports", (len(asked_ports(argv)), argv[-4]))
        elif SOURCE_PROBE_PATH in argv:
            found["source"] = tuple(argv[4:6])
        elif argv[0] == "cat" and "seclists" in argv[1]:
            found["lists"] += 1
        elif "nuclei" in argv:
            found["templates"] += len(argv[argv.index("-t") + 1].split(","))
    return found


PRESETS: dict[str, dict[str, Any]] = {
    "quick": {
        "ports": (100, "100"),
        "lists": 0,
        "search": 0,
        "templates": 25,
        "tls": ("120", "-p -S"),
        "source": ("300", "no"),
    },
    "standard": {
        "ports": (1000, "100"),
        "lists": 2,
        "search": 1200,
        "templates": 130,
        "tls": ("420", "-p -S -U"),
        "source": ("600", "yes"),
    },
    "deep": {
        "ports": (1000, "100"),
        "lists": 4,
        "search": 4500,
        "templates": 606,
        "tls": ("900", "-p -S -U -s -f"),
        "source": ("900", "yes"),
    },
}


@pytest.mark.parametrize("mode", list(PRESETS))
async def test_a_depth_asks_for_the_same_as_ever(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    assert await asked(tmp_path, monkeypatch, mode=mode) == PRESETS[mode]


@pytest.mark.parametrize("mode", list(PRESETS))
async def test_a_rate_limit_keeps_the_short_tls_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    found = await asked(tmp_path, monkeypatch, mode=mode, rate_limit=100.0)
    size = PRESETS[mode]["ports"][0]
    assert found == {**PRESETS[mode], "tls": PRESETS["quick"]["tls"], "ports": (size, "50")}


async def test_each_level_changes_only_its_own_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = {
        "ports": {"ports": (65535, "500")},
        "paths": {"lists": 4, "search": 4500},
        "nuclei": {"templates": 606},
        "tls": {"tls": PRESETS["deep"]["tls"]},
        # A quick scan gives the history the time it needs.
        "source": {"source": ("600", "yes")},
    }
    for name, change in expected.items():
        folder = tmp_path / name
        folder.mkdir()
        levels = check_levels.resolve("quick", {name: check_levels.CHOICES[name][-1]})
        with monkeypatch.context() as patch:
            found = await asked(folder, patch, mode="quick", levels=levels)
        assert found == {**PRESETS["quick"], **change}


async def test_without_the_search_no_row_says_it_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    levels = check_levels.resolve("deep", {"paths": "off"})
    found = await asked(tmp_path, monkeypatch, mode="deep", levels=levels)
    assert (found["lists"], found["search"]) == (0, 0)
    stored = json.loads((tmp_path / "checks.json").read_text())
    assert paths.PATHS.id not in {entry["id"] for entry in stored["checks"]}
    assert stored["settings"]["levels"] == check_levels.of_checks(levels)


def test_agents_search_themselves_when_the_check_does_not() -> None:
    targets = [{"type": "web_application", "details": {"target_url": SITE}}]
    seed_baseline_coverage(targets, "on", fixed_checks=True, paths_checked=False)
    [row] = [e for e in coverage.get_coverage_entries() if "content discovery" in e["risk_area"]]
    assert "`hidden paths`" not in row["evidence"]


async def _earlier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **changes: str) -> Any:
    folder = tmp_path / "first"
    folder.mkdir()
    levels = check_levels.resolve("standard", changes)
    with monkeypatch.context() as patch:
        await asked(folder, patch, mode="standard", levels=levels)
    return folder


@pytest.mark.parametrize(("consent", "size"), [(False, 1000), (True, 65535)])
async def test_a_retest_repeats_the_levels_and_asks_again_for_consent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, consent: bool, size: int
) -> None:
    first = await _earlier(tmp_path, monkeypatch, ports="all", tls="basic", nuclei="deep")
    earlier = read_earlier(first, [])
    now = check_levels.resolve("deep", all_ports=consent)
    found = await asked(tmp_path, monkeypatch, mode="deep", earlier=earlier, levels=now)
    assert found["ports"][0] == size
    assert found["tls"] == PRESETS["quick"]["tls"]
    assert found["templates"] == len(nuclei.templates_for("deep"))


async def test_a_scan_from_before_the_levels_had_those_of_its_depth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = await _earlier(tmp_path, monkeypatch)
    path = first / "checks.json"
    document = json.loads(path.read_text())
    before = read_earlier(first, [])
    del document["settings"]["levels"]
    path.write_text(json.dumps(document))
    assert before is not None
    assert read_earlier(first, []) == before
    for damaged in ({"ports": "all"}, {**before["settings"]["levels"], "tls": "x"}, [], None):
        document["settings"]["levels"] = damaged
        path.write_text(json.dumps(document))
        assert read_earlier(first, []) is None


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ([], {}),
        (
            ["--check-level", "paths=long", "--check-level", "TLS=basic"],
            {"paths": "long", "tls": "basic"},
        ),
        (["--checks", "classic", "--check-level", "topics=off"], {"topics": "off"}),
        (["--check-level", "ports=all"], {"all_ports": True}),
        (["--all-ports", "--check-level", "ports=all"], {"all_ports": True}),
        (["--checks", "classic", "--check-level", "paths=long"], "need the fixed checks"),
        (["--all-ports", "--check-level", "ports=100"], "contradicts"),
        (["--check-level", "paths"], "is not NAME=VALUE"),
        (["--check-level", "paths=huge"], "must be one of: off, short, long"),
        (["--check-level", "headers=off"], "unknown check level"),
        (["--check-level", "tls=basic", "--check-level", "tls=basic"], "given twice"),
        (["--retest", "x", "--check-level", "tls=basic"], "as the earlier scan did"),
    ],
)
def test_the_option_says_what_is_wrong(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    expected: Any,
) -> None:
    monkeypatch.setattr(sys, "argv", ["amberowl", "-n", "-t", f"{SITE}/", *options])
    if isinstance(expected, dict):
        args = parse_arguments()
        consent = expected.pop("all_ports", False)
        assert (args.check_levels, args.all_ports) == (expected, consent)
        return
    with pytest.raises(SystemExit):
        parse_arguments()
    assert expected in capsys.readouterr().err


@pytest.mark.parametrize("name", ["", "some-run"])
def test_a_resumed_scan_keeps_its_levels(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    argv = ["amberowl", "--resume", name, "--check-level", "topics=off"]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit):
        parse_arguments()
    assert "does not go with --resume" in capsys.readouterr().err
