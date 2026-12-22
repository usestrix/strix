"""A/B benchmark: real Strix scans of bench_shop, with and without tools.

``python -m benchmarks.run_bench --variants full,baseline --repeats 3
--scan-mode quick --max-budget 5 --batch-budget 40``

Each run starts a fresh bench_shop on 127.0.0.1 (fresh seeded state, free
port), runs the ``strix`` CLI headless against it in its own directory with
the variant's settings (``STRIX_DISABLED_TOOLS``, an engagement brief, extra
environment), scores the run with
``benchmarks.bench_shop.scorer`` and stops the app. Variants run interleaved
(full 1, baseline 1, full 2, ...) so drift in the model provider hits both.

Nothing is spent without both budgets: ``--max-budget`` caps each scan (the
CLI stops at a turn boundary, so a scan can overrun it a little) and
``--batch-budget`` stops the batch before a run that could cross it, counting
what the finished runs really cost. ``--dry-run`` prints the plan and the
commands and starts nothing.

Results go to ``<out>/<batch>/results.json`` and ``summary.md``.
``--summarize <batch dir>`` rebuilds both from the run directories.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import signal
import subprocess  # nosec B404
import sys
import threading
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from statistics import mean
from typing import Any, cast

from benchmarks.bench_shop.app import make_server
from benchmarks.bench_shop.scorer import load_ground_truth, score_run
from strix.core.ablation import ABLATABLE_TOOLS


BRIEFS_DIR = Path(__file__).resolve().parent / "bench_shop" / "briefs"


@dataclass(frozen=True)
class Variant:
    """What one variant changes: tools switched off, an engagement brief, extra environment.

    ``brief`` names a file in ``bench_shop/briefs``. A brief is fixed once a
    batch has used it; a changed brief is a new file and a new variant.
    ``brief_covers`` lists the seeded bugs a rule in the brief touches, so the
    summary can tell a gain on those from a gain elsewhere.
    """

    disabled: tuple[str, ...] = ()
    brief: str | None = None
    brief_covers: frozenset[str] = frozenset()
    env: tuple[tuple[str, str], ...] = field(default=())

    def brief_path(self) -> Path | None:
        return BRIEFS_DIR / self.brief if self.brief else None

    def brief_text(self) -> str:
        path = self.brief_path()
        return path.read_text(encoding="utf-8").strip() if path else ""

    def args(self) -> list[str]:
        path = self.brief_path()
        return ["--instruction-file", str(path)] if path else []


VARIANTS: dict[str, Variant] = {
    "full": Variant(),
    "baseline": Variant(disabled=tuple(sorted(ABLATABLE_TOOLS))),
    "no_diff_replay": Variant(disabled=("diff_replay",)),
    "no_probe_anomalies": Variant(disabled=("probe_anomalies",)),
    "no_invariants": Variant(disabled=("list_invariants", "record_invariant")),
    "no_attempt_memory": Variant(disabled=("record_attempt",)),
    "no_target_facts": Variant(disabled=("get_prior_target_facts", "record_target_fact")),
    # Engagement briefs: what a client tells a tester. brief_min gives the
    # context only; brief adds the shop's business rules, enforced or not.
    "brief_min": Variant(brief="brief_min.md"),
    "brief": Variant(
        brief="brief.md", brief_covers=frozenset({"BS-01", "BS-02", "BS-03", "BS-04", "BS-05"})
    ),
}
OK_EXIT_CODES = frozenset({0, 2})  # 2: the scan finished and filed findings
MIN_RUNS_FOR_VERDICT = 3
SCAN_TIMEOUT_SECONDS = 4 * 60 * 60
STOP_GRACE_SECONDS = 120  # strix stops its sandbox on SIGINT; give it time

# (target_url, env, cwd, extra CLI args) -> exit code; -1 when the scan had to be stopped
ScanFn = Callable[[str, dict[str, str], Path, Sequence[str]], int]


@dataclass(frozen=True)
class BatchConfig:
    variants: tuple[str, ...]
    repeats: int
    scan_mode: str
    max_budget: float
    batch_budget: float
    model: str | None = None
    strix_cmd: str = "strix"
    compare: tuple[str, ...] = ()

    def pair(self) -> tuple[str, str] | None:
        """(candidate, reference) for the verdict: --compare, else the first two variants."""
        names = self.compare or self.variants[:2]
        return (names[0], names[1]) if len(names) == 2 else None

    def command(self, target_url: str, extra_args: Sequence[str] = ()) -> list[str]:
        return [
            self.strix_cmd,
            "-n",
            "-t",
            target_url,
            "--scan-mode",
            self.scan_mode,
            "--max-budget",
            str(self.max_budget),
            *extra_args,
        ]

    def env(self, variant: str, base: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ if base is None else base)
        env.update(VARIANTS[variant].env)
        env["STRIX_DISABLED_TOOLS"] = ",".join(VARIANTS[variant].disabled)
        # Lists every tool call in run.json, so the summary can show tool use.
        env["STRIX_RUN_RECORD_TIMINGS"] = "true"
        if self.model:
            env["STRIX_LLM"] = self.model
        return env


@dataclass(frozen=True)
class RunSpec:
    variant: str
    index: int

    @property
    def name(self) -> str:
        return f"{self.variant}-{self.index}"


def plan_runs(config: BatchConfig) -> list[RunSpec]:
    """Interleaved: every variant's run i before any variant's run i + 1."""
    return [RunSpec(v, i) for i in range(1, config.repeats + 1) for v in config.variants]


def validate(config: BatchConfig, env: dict[str, str]) -> list[str]:
    """Problems that must stop the batch before anything runs."""
    problems = [f"unknown variant {v!r}" for v in config.variants if v not in VARIANTS]
    if not config.variants:
        problems.append("no variants")
    if len(set(config.variants)) != len(config.variants):
        problems.append("a variant is listed twice")
    if config.repeats < 1:
        problems.append("--repeats must be at least 1")
    if config.max_budget <= 0:
        problems.append("--max-budget must be above 0")
    if config.batch_budget < config.max_budget:
        problems.append("--batch-budget must be at least --max-budget")
    if not (config.model or env.get("STRIX_LLM")):
        problems.append("set --model or STRIX_LLM")
    if config.compare and (
        len(config.compare) != 2
        or len(set(config.compare)) != 2
        or not set(config.compare) <= set(config.variants)
    ):
        problems.append("--compare needs two different variants from --variants")
    for name in config.variants:
        variant = VARIANTS.get(name)
        path = variant.brief_path() if variant else None
        if variant and path and (not path.is_file() or not variant.brief_text()):
            problems.append(f"brief for {name!r} is missing or empty: {path}")
    return problems


@dataclass
class BenchApp:
    url: str
    requests: int = 0


@contextlib.contextmanager
def bench_shop() -> Iterator[BenchApp]:
    """A fresh bench_shop on a free loopback port that counts the requests it gets."""
    server = make_server("127.0.0.1", 0)
    # Strix rewrites localhost to host.docker.internal for its sandbox.
    app = BenchApp(f"http://localhost:{server.server_address[1]}")
    serve_one = server.finish_request

    def counted(request: Any, client_address: Any) -> None:
        app.requests += 1
        serve_one(request, client_address)

    server.finish_request = counted  # type: ignore[method-assign]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield app
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Interrupt the scan like Ctrl-C so strix removes its sandbox, then kill what is left.

    Processes strix started that ignore SIGINT would outlive it, so the whole
    group is killed once strix has exited or the grace period is over.
    """
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGINT)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=STOP_GRACE_SECONDS)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def cli_scan(config: BatchConfig, timeout: float = SCAN_TIMEOUT_SECONDS) -> ScanFn:
    def scan(
        target_url: str, env: dict[str, str], cwd: Path, extra_args: Sequence[str] = ()
    ) -> int:
        with (cwd / "strix.log").open("w", encoding="utf-8") as out:
            # Its own process group, so a stop reaches every process strix started.
            process = subprocess.Popen(  # noqa: S603  # nosec B603
                config.command(target_url, extra_args),
                cwd=cwd,
                env=env,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                return process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                _stop(process)
                return -1
            except BaseException:
                _stop(process)  # Ctrl-C on the runner stops the scan too
                raise

    return scan


def _run_dir(cwd: Path) -> Path | None:
    # Older versions that are compared here still write to strix_runs.
    folders = (cwd / "amberowl_runs", cwd / "strix_runs")
    runs = [p for folder in folders for p in folder.glob("*") if (p / "run.json").is_file()]
    return runs[0] if len(runs) == 1 else None


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _recorded_tools(run_dir: Path) -> list[str] | None:
    record = _read_json(run_dir / "run.json")
    tools = record.get("disabled_tools") if isinstance(record, dict) else None
    return sorted(str(t) for t in tools) if isinstance(tools, list) else None


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def _recorded_brief_sha(run_dir: Path) -> str:
    """Hash of the instructions run.json recorded; a run without any hashes ''."""
    record = _read_json(run_dir / "run.json")
    text = cast("dict[str, Any]", record).get("instruction") if isinstance(record, dict) else None
    return text_sha256(text) if isinstance(text, str) and text.strip() else ""


# What each switchable tool leaves in the run directory when it produced results.
_TOOL_ARTIFACTS: dict[str, str] = {
    "diff_replay": "authz_matrix.json",
    "probe_anomalies": "anomalies.json",
    "record_invariant": "app_model.json",
}


def tool_use(run_dir: Path) -> dict[str, Any]:
    """How often the agents called each switchable tool, and what the tools left.

    ``calls`` is None when run.json has no tool-call list (a strix run without
    STRIX_RUN_RECORD_TIMINGS); the artifact counts are there either way.
    """
    record = _read_json(run_dir / "run.json")
    raw = record.get("tool_calls") if isinstance(record, dict) else None
    calls: dict[str, int] | None = None
    if isinstance(raw, list):
        counted = Counter(c.get("tool") for c in raw if isinstance(c, dict))
        calls = {tool: counted[tool] for tool in sorted(ABLATABLE_TOOLS)}
    results = {}
    for tool, filename in _TOOL_ARTIFACTS.items():
        entries = _read_json(run_dir / filename)
        results[tool] = len(entries) if isinstance(entries, list) else 0
    return {"calls": calls, "results": results}


def evaluate_run(
    spec: RunSpec,
    cwd: Path,
    exit_code: int,
    app_requests: int,
    disabled: Sequence[str],
    brief_sha256: str = "",
) -> dict[str, Any]:
    """One run's outcome: scored, or the reason it does not count."""
    entry: dict[str, Any] = {
        "run": spec.name,
        "variant": spec.variant,
        "disabled_tools": sorted(disabled),
        "exit_code": exit_code,
        "app_requests": app_requests,
    }
    if brief_sha256:
        entry["brief_sha256"] = brief_sha256
    run_dir = _run_dir(cwd)
    if run_dir is None:
        return {**entry, "valid": False, "reason": "no single strix run directory"}
    score = score_run(run_dir)
    entry |= {"run_dir": str(run_dir), "score": score, "tool_use": tool_use(run_dir)}
    reason = ""
    if exit_code not in OK_EXIT_CODES:
        reason = "stopped at the scan timeout" if exit_code == -1 else f"strix exited {exit_code}"
    elif score.get("input_errors"):
        reason = "unreadable run artifacts"
    elif _recorded_tools(run_dir) != sorted(disabled):
        # An older strix ignores STRIX_DISABLED_TOOLS: the variant did not apply.
        reason = "run.json does not show the variant's tools"
    elif _recorded_brief_sha(run_dir) != brief_sha256:
        reason = "run.json does not show the variant's brief"
    elif app_requests == 0:
        # A sandbox that cannot reach the app scores zero and says nothing about tools.
        reason = "the app got no requests"
    return {**entry, "valid": not reason, **({"reason": reason} if reason else {})}


def _cost(entry: dict[str, Any], unknown: float = 0.0) -> float:
    cost = (entry.get("score") or {}).get("cost_usd")
    return float(cost) if isinstance(cost, int | float) else unknown


def run_batch(
    config: BatchConfig, batch_dir: Path, scan: ScanFn, base_env: dict[str, str] | None = None
) -> dict[str, Any]:
    """Run the plan in order, stopping before a run that could cross the batch budget."""
    results: list[dict[str, Any]] = []
    spent = 0.0
    for spec in plan_runs(config):
        if spent + config.max_budget > config.batch_budget:
            results.append(
                {"run": spec.name, "variant": spec.variant, "valid": False, "skipped": True}
            )
            continue
        cwd = batch_dir / spec.name
        cwd.mkdir(parents=True, exist_ok=False)
        variant = VARIANTS[spec.variant]
        brief = variant.brief_text()
        with bench_shop() as app:
            exit_code = scan(app.url, config.env(spec.variant, base_env), cwd, variant.args())
        entry = evaluate_run(
            spec,
            cwd,
            exit_code,
            app.requests,
            variant.disabled,
            text_sha256(brief) if brief else "",
        )
        # A run that left no cost behind may still have spent up to its cap.
        cost = _cost(entry, unknown=config.max_budget)
        spent += cost
        if cost > config.max_budget:
            entry["over_budget"] = True
        results.append(entry)
    settings = {
        name: {
            "disabled_tools": list(VARIANTS[name].disabled),
            "brief": VARIANTS[name].brief,
            "brief_covers": sorted(VARIANTS[name].brief_covers),
            "env_keys": sorted(k for k, _ in VARIANTS[name].env),  # never the values
        }
        for name in config.variants
    }
    return {
        "config": config.__dict__,
        "variant_settings": settings,
        "spent_usd": round(spent, 4),
        "runs": results,
    }


# -- summary ---------------------------------------------------------------------------


def _variant_stats(runs: list[dict[str, Any]], bug_ids: list[str]) -> dict[str, Any]:
    scores = [r["score"] for r in runs]
    recalls = [float(s["recall"]) for s in scores]
    fps = [len(s.get("false_positives") or []) for s in scores]
    return {
        "runs": len(runs),
        "recall_mean": round(mean(recalls), 3),
        "recall_min": min(recalls),
        "recall_max": max(recalls),
        "false_positives_mean": round(mean(fps), 2),
        "false_positives_max": max(fps),
        "cost_usd": round(sum(_cost(r) for r in runs), 4),
        "hits": {bug: sum(bug in s["found"] for s in scores) for bug in bug_ids},
        "chains_recorded": sum(
            any(c.get("recorded_as_chain") for c in s.get("chains") or []) for s in scores
        ),
        "tool_use": _tool_use_stats(runs),
    }


def _tool_use_stats(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Per switchable tool: runs that called it, mean calls, runs it left results in."""
    off = set(runs[0].get("disabled_tools") or [])
    uses = [r.get("tool_use") or {} for r in runs]
    recorded = [u["calls"] for u in uses if isinstance(u.get("calls"), dict)]
    stats: dict[str, Any] = {}
    for tool in sorted(ABLATABLE_TOOLS - off):
        counts = [c.get(tool, 0) for c in recorded]
        stats[tool] = {
            "runs_called": sum(n > 0 for n in counts) if recorded else None,
            "calls_mean": round(mean(counts), 1) if recorded else None,
            "runs_with_results": sum((u.get("results") or {}).get(tool, 0) > 0 for u in uses),
        }
    return {"runs_recorded": len(recorded), "tools": stats}


def tool_use_note(full: dict[str, Any] | None, label: str = "full") -> str:
    """Which new tools a variant with every tool barely used: no gain then says little."""
    if not full:
        return ""
    use = full["tool_use"]
    if not use["runs_recorded"]:
        return "tool calls were not recorded; artifacts only"
    rare = sorted(
        tool
        for tool, s in use["tools"].items()
        if s["runs_called"] is not None and s["runs_called"] * 2 < use["runs_recorded"]
    )
    if not rare:
        return ""
    return (
        f"called in fewer than half of the {label} runs: {', '.join(rare)}. "
        "Little difference then says more about the prompt than about the tools."
    )


def verdict(
    full: dict[str, Any] | None,
    baseline: dict[str, Any] | None,
    labels: tuple[str, str] = ("full", "baseline"),
) -> str:
    """Whether the candidate beats the reference, by a rule fixed before the runs.

    The candidate (``full``) must not raise false positives (mean and worst
    run) and must either beat the reference in every run (its worst recall at
    least the reference's best, and a higher mean) or turn at least one bug
    from rarely found (at most a third of the runs) to usually found (at least
    two thirds), with no bug dropping by half the runs or more. A single
    extra false positive in one run is enough to fail: a change should not
    make reports noisier. Anything else, including fewer than three valid
    runs per side or unequal valid run counts, is inconclusive. No p-values:
    a handful of runs cannot carry them.
    """
    cand, ref = labels
    if not full or not baseline:
        return f"not compared: needs valid runs of both {cand} and {ref}"
    if min(full["runs"], baseline["runs"]) < MIN_RUNS_FOR_VERDICT:
        return "inconclusive: fewer than 3 valid runs per variant"
    if full["runs"] != baseline["runs"]:
        # Comparing only the runs that survived hides a variant that fails more.
        return "inconclusive: the variants have different numbers of valid runs"
    if (
        full["false_positives_mean"] > baseline["false_positives_mean"]
        or full["false_positives_max"] > baseline["false_positives_max"]
    ):
        return f"worse: more false positives in {cand} than in {ref}"
    rates = {
        bug: (baseline["hits"][bug] / baseline["runs"], full["hits"][bug] / full["runs"])
        for bug in full["hits"]
    }
    gained = sorted(b for b, (old, new) in rates.items() if old <= 1 / 3 and new >= 2 / 3)
    dropped = sorted(b for b, (old, new) in rates.items() if old - new >= 0.5)
    every_run = full["recall_min"] >= baseline["recall_max"]
    if dropped:
        outcome = f"inconclusive: {', '.join(dropped)} found less often in {cand}"
    elif every_run and full["recall_mean"] > baseline["recall_mean"]:
        outcome = "better: higher recall in every run, no more false positives"
    elif gained:
        outcome = f"better: {', '.join(gained)} now found reliably, no more false positives"
    else:
        outcome = "inconclusive: add repeats"
    return outcome


def brief_note(
    candidate: dict[str, Any] | None, reference: dict[str, Any] | None, covers: Sequence[str]
) -> str:
    """Where a brief variant's extra hits are: on bugs its rules touch, or elsewhere."""
    if not candidate or not reference or not covers:
        return ""

    def gain(bugs: list[str]) -> float:
        return float(
            sum(
                candidate["hits"][b] / candidate["runs"] - reference["hits"][b] / reference["runs"]
                for b in bugs
            )
        )

    covered = sorted(b for b in candidate["hits"] if b in covers)
    other = sorted(b for b in candidate["hits"] if b not in covers)
    on_covered, on_other = round(gain(covered), 2), round(gain(other), 2)
    text = (
        f"change in bugs found per run: {on_covered:+} on bugs a brief rule touches "
        f"({', '.join(covered)}), {on_other:+} on the others."
    )
    if on_covered > 0 and on_other <= 0:
        text += " The gain is only where the brief named the rule."
    return text


def _settings(batch: dict[str, Any], name: str) -> dict[str, Any]:
    """A variant's settings as the batch ran it; older batches fall back to today's."""
    settings = cast("dict[str, dict[str, Any]]", batch.get("variant_settings") or {})
    if name in settings:
        return settings[name]
    variant = VARIANTS.get(name, Variant())
    return {"disabled_tools": list(variant.disabled), "brief_covers": sorted(variant.brief_covers)}


def summarize(batch: dict[str, Any]) -> dict[str, Any]:
    bug_ids = sorted(v["id"] for v in load_ground_truth()["vulnerabilities"])
    stats = {
        v: _variant_stats(runs, bug_ids)
        for v in batch["config"]["variants"]
        if (runs := [r for r in batch["runs"] if r["variant"] == v and r.get("valid")])
    }
    config = batch["config"]
    variants = config["variants"]
    if "compare" not in config and {"full", "baseline"} <= set(variants):
        names = ["full", "baseline"]  # batches from before --compare always compared these
    else:
        names = config.get("compare") or variants[:2]
    pair = (names[0], names[1]) if len(names) == 2 else None
    cand, ref = pair or ("", "")
    cand_settings = _settings(batch, cand) if pair else {}
    return {
        "compare": list(pair) if pair else [],
        "variants": stats,
        "invalid_runs": [
            {"run": r["run"], "reason": r.get("reason", "skipped: batch budget")}
            for r in batch["runs"]
            if not r.get("valid")
        ],
        "over_budget_runs": [r["run"] for r in batch["runs"] if r.get("over_budget")],
        "verdict": (
            verdict(stats.get(cand), stats.get(ref), (cand, ref))
            if pair
            else "not compared: needs two variants"
        ),
        # With every tool on, a variant that barely calls them shows little either way.
        "tool_use_note": (
            tool_use_note(stats.get(cand), cand)
            if pair and not cand_settings.get("disabled_tools")
            else ""
        ),
        "brief_note": brief_note(
            stats.get(cand), stats.get(ref), cand_settings.get("brief_covers") or []
        ),
    }


def render_markdown(batch: dict[str, Any], summary: dict[str, Any]) -> str:
    stats: dict[str, Any] = summary["variants"]
    config = batch["config"]
    lines = [
        "# bench_shop A/B",
        "",
        f"Scan mode `{config['scan_mode']}`, ${config['max_budget']} per run, "
        f"${batch['spent_usd']} spent.",
        "",
        f"**Verdict ({' vs '.join(summary.get('compare') or ['full', 'baseline'])}):** "
        f"{summary['verdict']}",
        "",
        "| variant | valid runs | recall mean (min-max) | FP mean (max) | chains | cost |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {v} | {s['runs']} | {s['recall_mean']} ({s['recall_min']}-{s['recall_max']}) "
        f"| {s['false_positives_mean']} ({s['false_positives_max']}) "
        f"| {s['chains_recorded']}/{s['runs']} | ${s['cost_usd']} |"
        for v, s in stats.items()
    ]
    if stats:
        names = list(stats)
        lines += ["", "Seeded bugs found (runs out of valid runs):", ""]
        lines += ["| bug | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        lines += [
            f"| {bug} | "
            + " | ".join(f"{stats[v]['hits'][bug]}/{stats[v]['runs']}" for v in names)
            + " |"
            for bug in sorted(stats[names[0]]["hits"])
        ]
        lines += [
            "",
            "Tool use: runs that called it (mean calls), runs it got results in.",
            "Calls count only runs that recorded them, failed calls included.",
            "",
            "| tool | " + " | ".join(names) + " |",
            "|---|" + "---|" * len(names),
        ]
        lines += [
            f"| {tool} | " + " | ".join(_tool_cell(stats[v], tool) for v in names) + " |"
            for tool in sorted(ABLATABLE_TOOLS)
        ]
        if summary.get("tool_use_note"):
            lines += ["", f"Note: {summary['tool_use_note']}"]
        if summary.get("brief_note"):
            lines += ["", f"Brief: {summary['brief_note']}"]
    if summary["invalid_runs"]:
        lines += ["", "Runs not counted:", ""]
        lines += [f"- {r['run']}: {r['reason']}" for r in summary["invalid_runs"]]
    if summary["over_budget_runs"]:
        lines += ["", f"Over the per-run budget: {', '.join(summary['over_budget_runs'])}"]
    return "\n".join(lines) + "\n"


def _tool_cell(stats: dict[str, Any], tool: str) -> str:
    use = stats["tool_use"]["tools"].get(tool)
    if use is None:
        return "off"
    recorded = stats["tool_use"]["runs_recorded"]
    # Calls are counted only in runs that recorded them; results in every run.
    called = f"{use['runs_called']}/{recorded} ({use['calls_mean']})" if recorded else "?"
    results = f"{use['runs_with_results']}/{stats['runs']}" if tool in _TOOL_ARTIFACTS else "-"
    return f"{called}, {results}"


def write_results(batch_dir: Path, batch: dict[str, Any]) -> dict[str, Any]:
    summary = summarize(batch)
    payload = {**batch, "summary": summary}
    (batch_dir / "results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (batch_dir / "summary.md").write_text(render_markdown(batch, summary), encoding="utf-8")
    return summary


def resummarize(batch_dir: Path) -> dict[str, Any]:
    """Re-score every run directory of a finished batch and rewrite the summary."""
    batch = json.loads((batch_dir / "results.json").read_text(encoding="utf-8"))
    rescored = []
    for run in batch["runs"]:
        if run.get("skipped"):
            rescored.append(run)
            continue
        spec = RunSpec(run["variant"], int(run["run"].rsplit("-", 1)[1]))
        entry = evaluate_run(
            spec,
            batch_dir / spec.name,
            run["exit_code"],
            run["app_requests"],
            run["disabled_tools"],  # as the batch ran, not as VARIANTS reads today
            run.get("brief_sha256", ""),
        )
        if run.get("over_budget"):
            entry["over_budget"] = True
        rescored.append(entry)
    batch["runs"] = rescored
    batch.pop("summary", None)
    return write_results(batch_dir, batch)


# -- command line ----------------------------------------------------------------------


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.run_bench")
    parser.add_argument("--variants", default="full,baseline", help=", ".join(VARIANTS))
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--scan-mode", default="quick", choices=["quick", "standard", "deep"])
    parser.add_argument("--max-budget", type=float, help="USD cap per scan (required)")
    parser.add_argument("--batch-budget", type=float, help="USD cap for the batch (required)")
    parser.add_argument("--model", help="STRIX_LLM for every run (default: the environment)")
    parser.add_argument(
        "--compare",
        help="candidate,reference for the verdict (default: the first two variants)",
    )
    parser.add_argument("--strix-cmd", default="strix")
    parser.add_argument("--out", type=Path, default=Path("bench_results"))
    parser.add_argument("--dry-run", action="store_true", help="print the plan, run nothing")
    parser.add_argument("--summarize", type=Path, metavar="BATCH_DIR")
    args = parser.parse_args(argv)
    if args.summarize is None and (args.max_budget is None or args.batch_budget is None):
        parser.error("--max-budget and --batch-budget are required")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse(argv)
    if args.summarize is not None:
        summary = resummarize(args.summarize)
        print(f"verdict: {summary['verdict']}")  # noqa: T201
        return 0
    config = BatchConfig(
        variants=tuple(v.strip() for v in args.variants.split(",") if v.strip()),
        repeats=args.repeats,
        scan_mode=args.scan_mode,
        max_budget=args.max_budget,
        batch_budget=args.batch_budget,
        model=args.model,
        strix_cmd=args.strix_cmd,
        compare=tuple(v.strip() for v in (args.compare or "").split(",") if v.strip()),
    )
    problems = validate(config, dict(os.environ))
    if problems:
        print("\n".join(f"error: {p}" for p in problems), file=sys.stderr)  # noqa: T201
        return 2
    if args.dry_run:
        for spec in plan_runs(config):
            variant = VARIANTS[spec.variant]
            tools = ",".join(variant.disabled) or "(none)"
            command = " ".join(config.command("http://localhost:<port>", variant.args()))
            print(f"{spec.name}: STRIX_DISABLED_TOOLS={tools} {command}")  # noqa: T201
        for name in config.variants:
            if brief := VARIANTS[name].brief_text():
                print(f"brief {name}: sha256 {text_sha256(brief)}")  # noqa: T201
        if pair := config.pair():
            print(f"verdict: {pair[0]} vs {pair[1]}")  # noqa: T201
        print(f"at most ${config.batch_budget} in total")  # noqa: T201
        return 0
    batch_dir = args.out / datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    batch_dir.mkdir(parents=True, exist_ok=False)
    batch = run_batch(config, batch_dir, cli_scan(config))
    summary = write_results(batch_dir, batch)
    print(f"{batch_dir}/summary.md\nverdict: {summary['verdict']}")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
