"""The A/B bench runner and the STRIX_DISABLED_TOOLS switch it relies on.

No LLM and no Docker: a fake scan talks to the real bench_shop the runner
starts and writes the run artifacts a real scan would.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from benchmarks import run_bench
from benchmarks.run_bench import (
    VARIANTS,
    BatchConfig,
    plan_runs,
    resummarize,
    run_batch,
    summarize,
    validate,
    verdict,
    write_results,
)
from strix.agents import factory
from strix.config import loader
from strix.core.ablation import ABLATABLE_TOOLS, UnknownDisabledToolError, disabled_tools
from strix.report.state import ReportState
from strix.tools.app_model.invariants import expand


if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence


@pytest.fixture
def switch(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    def set_disabled(value: str) -> None:
        monkeypatch.setenv("STRIX_DISABLED_TOOLS", value)
        loader._cached = None

    yield set_disabled
    monkeypatch.delenv("STRIX_DISABLED_TOOLS", raising=False)
    loader._cached = None


# -- STRIX_DISABLED_TOOLS --------------------------------------------------------------


def test_disabled_tools_leave_the_agents_and_their_prompts(switch: Any) -> None:
    switch(
        " diff_replay , probe_anomalies,record_invariant,list_invariants,record_attempt,"
        "record_target_fact,get_prior_target_facts "
    )
    assert disabled_tools() == ABLATABLE_TOOLS
    for is_root in (True, False):
        agent = factory.build_strix_agent(
            is_root=is_root, skills=["idor", "broken_function_level_authorization"]
        )
        assert not ABLATABLE_TOOLS & {t.name for t in agent.tools}
        assert isinstance(agent.instructions, str)
        assert not any(name in agent.instructions for name in ABLATABLE_TOOLS)
        assert "record_attack_chain" in agent.instructions or not is_root


def test_without_the_switch_every_tool_and_mention_is_there(switch: Any) -> None:
    switch("")
    agent = factory.build_strix_agent(is_root=True, skills=["idor"])
    assert {t.name for t in agent.tools} >= ABLATABLE_TOOLS
    assert isinstance(agent.instructions, str)
    assert all(name in agent.instructions for name in ABLATABLE_TOOLS)


def test_one_tool_off_keeps_the_others(switch: Any) -> None:
    switch("probe_anomalies")
    agent = factory.build_strix_agent(is_root=True)
    names = {t.name for t in agent.tools}
    assert "probe_anomalies" not in names
    assert {"diff_replay", "record_invariant"} <= names
    assert isinstance(agent.instructions, str)
    assert "probe_anomalies" not in agent.instructions
    assert "`diff_replay` tests authorization" in agent.instructions


def test_an_unknown_or_required_tool_is_refused(switch: Any) -> None:
    for value in ("diff_replay,dif_replay", "finish_scan", "create_vulnerability_report"):
        switch(value)
        with pytest.raises(UnknownDisabledToolError):
            disabled_tools()


def test_the_run_record_says_which_tools_were_off(switch: Any) -> None:
    switch("diff_replay")
    state = ReportState("bench-run")
    state.set_scan_config({"targets": [], "scan_mode": "quick"})
    assert state.run_record["disabled_tools"] == ["diff_replay"]
    switch("")
    state.set_scan_config({"targets": [], "scan_mode": "quick"})
    assert state.run_record["disabled_tools"] == []


# -- runner ----------------------------------------------------------------------------


FULL_FINDINGS = [
    {"id": "v1", "method": "GET", "endpoint": "/api/orders/12"},
    {"id": "v2", "method": "GET", "endpoint": "/api/products/search?q=x"},
    {"id": "v3", "method": "POST", "endpoint": "/api/profile"},
]
BASELINE_FINDINGS = [{"id": "v1", "method": "GET", "endpoint": "/api/orders/12"}]


class FakeScan:
    """Writes what a real scan would; checks the app is up while it 'scans'."""

    def __init__(self, cost: float = 1.0, exit_codes: dict[str, int] | None = None) -> None:
        self.cost = cost
        self.exit_codes = exit_codes or {}
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self, target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
    ) -> int:
        with urllib.request.urlopen(f"{target_url}/api/products", timeout=5) as reply:  # noqa: S310  # nosec B310 - loopback test server
            status = reply.status
        disabled = sorted(filter(None, env["STRIX_DISABLED_TOOLS"].split(",")))
        self.calls.append(
            {"cwd": cwd.name, "disabled": disabled, "status": status, "url": target_url}
        )
        run_dir = cwd / "amberowl_runs" / "scan-1a2b"
        run_dir.mkdir(parents=True)
        findings = BASELINE_FINDINGS if disabled else FULL_FINDINGS
        (run_dir / "vulnerabilities.json").write_text(json.dumps(findings), encoding="utf-8")
        record = {
            "run_name": run_dir.name,
            "status": "completed",
            "disabled_tools": disabled,
            "instruction": _instruction(extra_args),
            "llm_usage": {"cost": self.cost},
        }
        (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
        return self.exit_codes.get(cwd.name, 2)


def _instruction(extra_args: Sequence[str]) -> str:
    """What strix records for --instruction-file: the file's text."""
    args = list(extra_args)
    if "--instruction-file" not in args:
        return ""
    return Path(args[args.index("--instruction-file") + 1]).read_text(encoding="utf-8").strip()


def _config(**overrides: Any) -> BatchConfig:
    values: dict[str, Any] = {
        "variants": ("full", "baseline"),
        "repeats": 3,
        "scan_mode": "quick",
        "max_budget": 1.0,
        "batch_budget": 10.0,
        "model": "test/model",
    }
    return BatchConfig(**(values | overrides))


def test_runs_are_interleaved() -> None:
    assert [s.name for s in plan_runs(_config())] == [
        "full-1",
        "baseline-1",
        "full-2",
        "baseline-2",
        "full-3",
        "baseline-3",
    ]


def test_validation_stops_bad_batches() -> None:
    assert validate(_config(), {}) == []
    problems = validate(
        _config(variants=("full", "nope"), max_budget=0, batch_budget=-1, model=None), {}
    )
    assert "unknown variant 'nope'" in problems
    assert "--max-budget must be above 0" in problems
    assert "--batch-budget must be at least --max-budget" in problems
    assert "set --model or STRIX_LLM" in problems
    assert validate(_config(model=None), {"STRIX_LLM": "x/y"}) == []
    assert "a variant is listed twice" in validate(_config(variants=("full", "full")), {})


def test_variant_env_sets_only_the_switch_and_model() -> None:
    env = _config().env("baseline", {"PATH": "/bin", "STRIX_DISABLED_TOOLS": "stale"})
    assert env == {
        "PATH": "/bin",
        "STRIX_DISABLED_TOOLS": ",".join(VARIANTS["baseline"].disabled),
        "STRIX_LLM": "test/model",
        "STRIX_RUN_RECORD_TIMINGS": "true",
    }
    assert _config().env("full", {})["STRIX_DISABLED_TOOLS"] == ""
    assert set(VARIANTS["baseline"].disabled) == ABLATABLE_TOOLS


def test_a_batch_scores_every_run_against_a_fresh_app(tmp_path: Path) -> None:
    scan = FakeScan()
    batch = run_batch(_config(), tmp_path, scan, base_env={})
    assert [c["status"] for c in scan.calls] == [200] * 6
    assert [c["disabled"] for c in scan.calls][:2] == [[], sorted(ABLATABLE_TOOLS)]
    assert all(r["valid"] for r in batch["runs"])
    assert batch["spent_usd"] == 6.0

    summary = write_results(tmp_path, batch)
    full, baseline = summary["variants"]["full"], summary["variants"]["baseline"]
    assert (full["recall_mean"], baseline["recall_mean"]) == (0.3, 0.1)
    assert full["hits"]["BS-10"] == 3
    assert baseline["hits"]["BS-10"] == 0
    assert summary["verdict"].startswith("better: higher recall in every run")
    saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert saved["summary"]["verdict"] == summary["verdict"]
    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "| BS-10 | 3/3 | 0/3 |" in markdown


def test_the_batch_budget_stops_before_a_run_could_cross_it(tmp_path: Path) -> None:
    batch = run_batch(_config(batch_budget=2.5), tmp_path, FakeScan(), base_env={})
    assert [r.get("skipped", False) for r in batch["runs"]] == [
        False,
        False,
        True,
        True,
        True,
        True,
    ]
    assert batch["spent_usd"] == 2.0
    assert not (tmp_path / "full-2").exists()
    summary = summarize(batch)
    assert summary["verdict"] == "inconclusive: fewer than 3 valid runs per variant"
    assert {"run": "full-2", "reason": "skipped: batch budget"} in summary["invalid_runs"]


def test_overruns_count_against_the_batch(tmp_path: Path) -> None:
    batch = run_batch(_config(batch_budget=2.5), tmp_path, FakeScan(cost=1.6), base_env={})
    assert [r.get("skipped", False) for r in batch["runs"]][:2] == [False, True]
    assert batch["runs"][0]["over_budget"] is True
    assert summarize(batch)["over_budget_runs"] == ["full-1"]


def test_failed_and_mislabelled_runs_do_not_count(tmp_path: Path) -> None:
    class StaleStrix(FakeScan):
        def __call__(
            self, target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
        ) -> int:
            return super().__call__(
                target_url, {**env, "STRIX_DISABLED_TOOLS": ""}, cwd, extra_args
            )  # an old strix that ignores the switch

    batch = run_batch(
        _config(variants=("baseline",), repeats=1), tmp_path, StaleStrix(), base_env={}
    )
    assert batch["runs"][0]["reason"] == "run.json does not show the variant's tools"

    crashed = run_batch(
        _config(variants=("full",), repeats=1),
        tmp_path / "b",
        FakeScan(exit_codes={"full-1": 1}),
        base_env={},
    )
    assert crashed["runs"][0]["reason"] == "strix exited 1"

    def nothing(
        target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
    ) -> int:
        del target_url, env, cwd, extra_args
        return 1

    empty = run_batch(_config(variants=("full",), repeats=1), tmp_path / "c", nothing, base_env={})
    assert empty["runs"][0] == {
        "run": "full-1",
        "variant": "full",
        "disabled_tools": [],
        "exit_code": 1,
        "app_requests": 0,
        "valid": False,
        "reason": "no single strix run directory",
    }
    assert summarize(empty)["variants"] == {}
    assert "not compared" in summarize(empty)["verdict"]


def _stats(
    runs: int, hits: dict[str, int], recalls: tuple[float, float, float], fp: tuple[float, int]
) -> dict[str, Any]:
    return {
        "runs": runs,
        "hits": hits,
        "recall_min": recalls[0],
        "recall_mean": recalls[1],
        "recall_max": recalls[2],
        "false_positives_mean": fp[0],
        "false_positives_max": fp[1],
    }


def test_verdict_rule() -> None:
    base = _stats(3, {"A": 0, "B": 3}, (0.1, 0.2, 0.3), (1.0, 1))
    assert verdict(_stats(3, {"A": 3, "B": 3}, (0.3, 0.4, 0.5), (1.0, 1)), base).startswith(
        "better: higher"
    )
    # Overlapping recall, but one bug turns from never to always found.
    assert verdict(_stats(3, {"A": 2, "B": 3}, (0.1, 0.25, 0.4), (0.0, 1)), base) == (
        "better: A now found reliably, no more false positives"
    )
    assert verdict(_stats(3, {"A": 3, "B": 3}, (0.3, 0.4, 0.5), (1.3, 1)), base).startswith("worse")
    assert verdict(_stats(3, {"A": 3, "B": 3}, (0.3, 0.4, 0.5), (1.0, 2)), base).startswith("worse")
    assert verdict(_stats(3, {"A": 3, "B": 1}, (0.3, 0.4, 0.5), (1.0, 1)), base) == (
        "inconclusive: B found less often in full"
    )
    assert (
        verdict(_stats(3, {"A": 1, "B": 3}, (0.1, 0.2, 0.3), (1.0, 1)), base)
        == "inconclusive: add repeats"
    )
    assert verdict(_stats(2, {"A": 2, "B": 2}, (0.3, 0.4, 0.5), (0.0, 0)), base).startswith(
        "inconclusive: fewer"
    )


def test_summaries_can_be_rebuilt_from_the_run_directories(tmp_path: Path) -> None:
    batch = run_batch(_config(repeats=1), tmp_path, FakeScan(), base_env={})
    write_results(tmp_path, batch)
    extra = tmp_path / "baseline-1" / "amberowl_runs" / "scan-1a2b" / "vulnerabilities.json"
    extra.write_text(json.dumps(FULL_FINDINGS), encoding="utf-8")
    summary = resummarize(tmp_path)
    assert summary["variants"]["baseline"]["hits"]["BS-10"] == 1


def test_dry_run_and_required_budgets(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "out"
    code = run_bench.main(
        [
            "--dry-run",
            "--model",
            "x/y",
            "--repeats",
            "1",
            "--max-budget",
            "2",
            "--batch-budget",
            "4",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    printed = capsys.readouterr().out
    assert "full-1: STRIX_DISABLED_TOOLS=(none) strix -n -t http://localhost:<port>" in printed
    assert "baseline-1: STRIX_DISABLED_TOOLS=diff_replay," in printed
    assert not out.exists()
    with pytest.raises(SystemExit):
        run_bench.main(["--dry-run", "--model", "x/y"])
    assert (
        run_bench.main(
            [
                "--variants",
                "full,typo",
                "--model",
                "x/y",
                "--max-budget",
                "1",
                "--batch-budget",
                "1",
                "--dry-run",
            ]
        )
        == 2
    )


# -- review regressions ----------------------------------------------------------------


def test_invariant_hints_do_not_name_a_switched_off_tool(switch: Any) -> None:
    switch("")
    with_tool = [h.how for kind in ("ownership", "role_gate") for h in expand(kind, [])[0]]
    assert any("diff_replay" in how for how in with_tool)
    switch("diff_replay")
    without = [h.how for kind in ("ownership", "role_gate") for h in expand(kind, [])[0]]
    assert not any("diff_replay" in how for how in without)
    assert any("through the proxy" in how for how in without)


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")
def test_a_scan_that_hangs_is_stopped_with_its_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time  # noqa: PLC0415 - only this test measures time

    # A shell under load can miss the first signal. Then the whole group is killed.
    monkeypatch.setattr(run_bench, "STOP_GRACE_SECONDS", 5)
    fake = tmp_path / "fake-strix"
    fake.write_text("#!/bin/sh\nsleep 60 &\necho $! > child.pid\nwait\n", encoding="utf-8")
    fake.chmod(0o755)
    scan = run_bench.cli_scan(_config(strix_cmd=str(fake)), timeout=1)
    started = time.monotonic()
    assert scan("http://localhost:1", {"PATH": "/bin:/usr/bin"}, tmp_path, ()) == -1
    assert time.monotonic() - started < 30
    child = int((tmp_path / "child.pid").read_text(encoding="utf-8"))
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)  # the scan's own children are gone too


def test_unknown_cost_counts_as_the_whole_run_budget(tmp_path: Path) -> None:
    class NoCost(FakeScan):
        def __call__(
            self, target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
        ) -> int:
            code = super().__call__(target_url, env, cwd, extra_args)
            record_path = next((cwd / "amberowl_runs").glob("*")) / "run.json"
            record = json.loads(record_path.read_text(encoding="utf-8"))
            record.pop("llm_usage")
            record_path.write_text(json.dumps(record), encoding="utf-8")
            return code

    batch = run_batch(_config(batch_budget=2.0), tmp_path, NoCost(), base_env={})
    assert batch["spent_usd"] == 2.0
    assert [r.get("skipped", False) for r in batch["runs"]][:3] == [False, False, True]


def test_a_scan_that_never_reached_the_app_does_not_count(tmp_path: Path) -> None:
    def blind(
        target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
    ) -> int:
        del target_url, extra_args
        run_dir = cwd / "amberowl_runs" / "scan"
        run_dir.mkdir(parents=True)
        (run_dir / "vulnerabilities.json").write_text("[]", encoding="utf-8")
        disabled = sorted(filter(None, env["STRIX_DISABLED_TOOLS"].split(",")))
        record = {"status": "completed", "disabled_tools": disabled, "llm_usage": {"cost": 0.1}}
        (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
        return 0

    batch = run_batch(_config(variants=("full",), repeats=1), tmp_path, blind, base_env={})
    assert batch["runs"][0]["reason"] == "the app got no requests"


def test_resummarize_keeps_what_the_batch_recorded(tmp_path: Path) -> None:
    batch = run_batch(_config(repeats=1, batch_budget=5), tmp_path, FakeScan(cost=1.5), base_env={})
    write_results(tmp_path, batch)
    summary = resummarize(tmp_path)
    assert summary["over_budget_runs"] == ["full-1", "baseline-1"]
    saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert all(r["valid"] for r in saved["runs"])


def test_unequal_valid_runs_are_inconclusive() -> None:
    base = _stats(3, {"A": 0}, (0.1, 0.1, 0.1), (0.0, 0))
    full = _stats(4, {"A": 4}, (0.3, 0.3, 0.3), (0.0, 0))
    assert verdict(full, base) == "inconclusive: the variants have different numbers of valid runs"


# -- tool use --------------------------------------------------------------------------


class ToolUsingScan(FakeScan):
    """The full variant calls diff_replay twice and gets a result; nothing else."""

    def __init__(self, record_calls: bool = True) -> None:
        super().__init__()
        self.record_calls = record_calls

    def __call__(
        self, target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
    ) -> int:
        code = super().__call__(target_url, env, cwd, extra_args)
        run_dir = next((cwd / "amberowl_runs").glob("*"))
        record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        full = not env["STRIX_DISABLED_TOOLS"]
        if self.record_calls:
            calls = ["diff_replay", "diff_replay", "list_requests"] if full else ["list_requests"]
            record["tool_calls"] = [{"tool": name, "duration_ms": 5} for name in calls]
        (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
        if full:
            matrix = [{"request_id": "7", "verdict": "other_identity_gets_owner_data"}]
            (run_dir / "authz_matrix.json").write_text(json.dumps(matrix), encoding="utf-8")
        return code


def test_the_summary_shows_which_tools_the_agents_used(tmp_path: Path) -> None:
    batch = run_batch(_config(), tmp_path, ToolUsingScan(), base_env={})
    assert batch["runs"][0]["tool_use"] == {
        "calls": {
            "diff_replay": 2,
            "get_prior_target_facts": 0,
            "list_invariants": 0,
            "probe_anomalies": 0,
            "record_attempt": 0,
            "record_invariant": 0,
            "record_target_fact": 0,
        },
        "results": {"diff_replay": 1, "probe_anomalies": 0, "record_invariant": 0},
    }
    summary = write_results(tmp_path, batch)
    full = summary["variants"]["full"]["tool_use"]
    assert full["runs_recorded"] == 3
    assert full["tools"]["diff_replay"] == {
        "runs_called": 3,
        "calls_mean": 2,
        "runs_with_results": 3,
    }
    assert full["tools"]["probe_anomalies"]["runs_called"] == 0
    assert summary["variants"]["baseline"]["tool_use"]["tools"] == {}
    assert summary["tool_use_note"].startswith(
        "called in fewer than half of the full runs: get_prior_target_facts, "
        "list_invariants, probe_anomalies, record_attempt, record_invariant, record_target_fact"
    )
    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "| diff_replay | 3/3 (2), 3/3 | off |" in markdown
    assert "| list_invariants | 0/3 (0), - | off |" in markdown
    assert "Note: called in fewer than half" in markdown


def test_without_recorded_calls_only_artifacts_count(tmp_path: Path) -> None:
    batch = run_batch(_config(repeats=1), tmp_path, ToolUsingScan(record_calls=False), base_env={})
    summary = write_results(tmp_path, batch)
    full = summary["variants"]["full"]["tool_use"]
    assert full["runs_recorded"] == 0
    assert full["tools"]["diff_replay"] == {
        "runs_called": None,
        "calls_mean": None,
        "runs_with_results": 1,
    }
    assert summary["tool_use_note"] == "tool calls were not recorded; artifacts only"
    assert "| diff_replay | ?, 1/1 | off |" in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_mixed_recording_counts_calls_out_of_the_recorded_runs(tmp_path: Path) -> None:
    class Mixed(ToolUsingScan):
        def __call__(
            self, target_url: str, env: dict[str, str], cwd: Path, _extra_args: Sequence[str] = ()
        ) -> int:
            self.record_calls = cwd.name != "full-2"
            return super().__call__(target_url, env, cwd)

    batch = run_batch(_config(variants=("full",)), tmp_path, Mixed(), base_env={})
    summary = write_results(tmp_path, batch)
    use = summary["variants"]["full"]["tool_use"]
    assert use["runs_recorded"] == 2
    assert use["tools"]["diff_replay"]["runs_with_results"] == 3
    assert "| diff_replay | 2/2 (2), 3/3 |" in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_old_batches_without_tool_use_still_summarize(tmp_path: Path) -> None:
    batch = run_batch(_config(repeats=1), tmp_path, FakeScan(), base_env={})
    for run in batch["runs"]:
        run.pop("tool_use", None)
    write_results(tmp_path, batch)
    summary = resummarize(tmp_path)
    assert summary["tool_use_note"] == "tool calls were not recorded; artifacts only"


# -- engagement brief variants ---------------------------------------------------------


def test_brief_variants_pass_the_file_and_are_checked_in_run_json(tmp_path: Path) -> None:
    config = _config(variants=("brief", "full"), repeats=3)
    assert validate(config, {}) == []
    scan = FakeScan()
    batch = run_batch(config, tmp_path, scan, base_env={})
    assert all(r["valid"] for r in batch["runs"])
    brief_runs = [r for r in batch["runs"] if r["variant"] == "brief"]
    expected = run_bench.text_sha256(VARIANTS["brief"].brief_text())
    assert {r["brief_sha256"] for r in brief_runs} == {expected}
    assert all("brief_sha256" not in r for r in batch["runs"] if r["variant"] == "full")
    assert batch["variant_settings"]["brief"]["brief"] == "brief.md"
    assert batch["variant_settings"]["brief"]["brief_covers"] == [
        "BS-01",
        "BS-02",
        "BS-03",
        "BS-04",
        "BS-05",
    ]

    summary = write_results(tmp_path, batch)
    assert summary["compare"] == ["brief", "full"]
    assert summary["verdict"].startswith("inconclusive")  # same fake findings for both
    assert (
        "on bugs a brief rule touches (BS-01, BS-02, BS-03, BS-04, BS-05)"
        in (summary["brief_note"])
    )
    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "**Verdict (brief vs full):**" in markdown
    # Rebuilt from the run directories, the recorded hash still has to match.
    resummarize(tmp_path)
    saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert all(r["valid"] for r in saved["runs"])


def test_a_run_without_the_variants_brief_does_not_count(tmp_path: Path) -> None:
    class NoBrief(FakeScan):
        def __call__(
            self, target_url: str, env: dict[str, str], cwd: Path, _extra_args: Sequence[str] = ()
        ) -> int:
            return super().__call__(target_url, env, cwd, ())  # brief never reached strix

    batch = run_batch(_config(variants=("brief",), repeats=1), tmp_path, NoBrief(), base_env={})
    assert batch["runs"][0]["reason"] == "run.json does not show the variant's brief"

    class StrayBrief(FakeScan):
        def __call__(
            self, target_url: str, env: dict[str, str], cwd: Path, _extra_args: Sequence[str] = ()
        ) -> int:
            brief = ["--instruction-file", str(VARIANTS["brief_min"].brief_path())]
            return super().__call__(target_url, env, cwd, brief)

    stray = run_batch(
        _config(variants=("full",), repeats=1), tmp_path / "b", StrayBrief(), base_env={}
    )
    assert stray["runs"][0]["reason"] == "run.json does not show the variant's brief"


def test_compare_picks_the_verdict_pair() -> None:
    assert _config().pair() == ("full", "baseline")
    assert _config(variants=("full", "brief", "brief_min"), compare=("brief", "full")).pair() == (
        "brief",
        "full",
    )
    bad = "--compare needs two different variants from --variants"
    assert bad in validate(_config(compare=("brief", "full")), {})
    assert bad in validate(_config(compare=("full", "full")), {})
    assert validate(_config(variants=("full", "brief"), compare=("brief", "full")), {}) == []


def test_verdict_names_the_compared_variants() -> None:
    ref = _stats(3, {"A": 0}, (0.1, 0.1, 0.1), (0.0, 0))
    worse = _stats(3, {"A": 3}, (0.3, 0.3, 0.3), (1.0, 1))
    assert (
        verdict(worse, ref, ("brief", "full"))
        == "worse: more false positives in brief than in full"
    )
    assert verdict(None, ref, ("brief", "full")) == (
        "not compared: needs valid runs of both brief and full"
    )


def test_brief_note_splits_covered_and_other_bugs() -> None:
    ref = _stats(3, {"BS-01": 0, "BS-09": 1}, (0.1, 0.1, 0.1), (0.0, 0))
    only_covered = _stats(3, {"BS-01": 3, "BS-09": 1}, (0.2, 0.2, 0.2), (0.0, 0))
    note = run_bench.brief_note(only_covered, ref, ["BS-01"])
    assert "+1.0 on bugs a brief rule touches (BS-01), +0.0 on the others" in note
    assert note.endswith("The gain is only where the brief named the rule.")
    both = _stats(3, {"BS-01": 3, "BS-09": 3}, (0.3, 0.3, 0.3), (0.0, 0))
    assert "only where" not in run_bench.brief_note(both, ref, ["BS-01"])
    assert run_bench.brief_note(both, ref, []) == ""


def test_briefs_name_no_bug_host_or_account() -> None:
    truth = json.loads(
        (Path(run_bench.__file__).parent / "bench_shop" / "ground_truth.json").read_text(
            encoding="utf-8"
        )
    )
    for name in ("brief", "brief_min"):
        text = VARIANTS[name].brief_text()
        lowered = text.lower()
        assert text
        # No endpoint, host, port or login: the port changes each run, and
        # strix reads <username> tags from instructions as provisioned accounts.
        assert "/api/" not in lowered
        assert "localhost" not in lowered
        assert "127.0.0.1" not in lowered
        assert "<username>" not in lowered
        assert "password:" not in lowered
        for bug in truth["vulnerabilities"]:
            assert bug["id"].lower() not in lowered
            assert bug["class"].replace("_", " ") not in lowered
    assert VARIANTS["brief_min"].brief_covers == frozenset()


def test_missing_brief_file_stops_the_batch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(run_bench, "BRIEFS_DIR", tmp_path)
    assert "brief for 'brief' is missing or empty" in " ".join(
        validate(_config(variants=("brief", "full")), {})
    )


def test_dry_run_prints_the_brief_and_the_pair(capsys: pytest.CaptureFixture[str]) -> None:
    code = run_bench.main(
        [
            "--dry-run",
            "--model",
            "x/y",
            "--repeats",
            "1",
            "--max-budget",
            "2",
            "--batch-budget",
            "5",
            "--variants",
            "full,brief",
            "--compare",
            "brief,full",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "--instruction-file" in out
    assert f"brief brief: sha256 {run_bench.text_sha256(VARIANTS['brief'].brief_text())}" in out
    assert "verdict: brief vs full" in out


def test_old_batches_keep_the_full_vs_baseline_verdict(tmp_path: Path) -> None:
    batch = run_batch(
        _config(variants=("baseline", "full"), repeats=3), tmp_path, FakeScan(), base_env={}
    )
    batch["config"].pop("compare")  # written before --compare existed
    batch.pop("variant_settings")
    for run in batch["runs"]:
        run.pop("brief_sha256", None)
    summary = summarize(json.loads(json.dumps(batch)))
    assert summary["compare"] == ["full", "baseline"]
    assert summary["verdict"].startswith("better: higher recall in every run")


def test_a_compared_variant_without_valid_runs_is_not_compared(tmp_path: Path) -> None:
    batch = run_batch(
        _config(variants=("brief", "full"), repeats=1),
        tmp_path,
        FakeScan(exit_codes={"brief-1": 1}),
        base_env={},
    )
    summary = summarize(json.loads(json.dumps(batch)))
    assert summary["verdict"] == "not compared: needs valid runs of both brief and full"
    assert summary["brief_note"] == ""
