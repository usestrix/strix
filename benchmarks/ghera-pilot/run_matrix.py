"""Run 32 fresh, randomized APK-only trials with budget/time and isolation gates."""

# Fixed CLI/Docker argv and operator-controlled paths; status output is non-secret.
# ruff: noqa: INP001, S603, S607, T201
from __future__ import annotations

import argparse
import json
import math
import os
import random
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "android-jadx"))
from run_ab import freeze_config, sha256, summarize_trial


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARMS = ("empty", "J", "P", "A", "JP", "JA", "PA", "JPA")
BUDGET = 3.0
TOTAL_BUDGET = 96.0
WALL_LIMIT = None


def trial_order(assets: list[str], seed: int = 20261212) -> list[tuple[str, str]]:
    rng = random.Random(seed)  # noqa: S311 -- deterministic experiment order, not security
    blocks = list(assets)
    rng.shuffle(blocks)
    order = []
    for asset in blocks:
        arms = list(ARMS)
        rng.shuffle(arms)
        order.extend((asset, arm) for arm in arms)
    return order


def cleanup_containers(run_id: str) -> None:
    ids = subprocess.check_output(
        [
            "docker",
            "ps",
            "-aq",
            "--filter",
            f"label=strix-run-id={run_id}",
        ],
        text=True,
    ).split()
    if ids:
        subprocess.run(
            ["docker", "rm", "-f", *ids],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def launch(
    command: list[str], directory: Path, env: dict[str, str], seconds: int | None
) -> tuple[int, bool]:
    with (directory / "scan.log").open("w") as log:
        process = subprocess.Popen(
            command,
            cwd=directory,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            return process.wait(timeout=seconds), False
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            return process.returncode, True


def reconcile_prior(path: Path) -> list[dict]:
    """Keep interrupted attempts and recover a naturally finished in-flight CLI."""
    previous = json.loads(path.read_text())
    attempts = []
    for original in previous["trials"]:
        trial = dict(original)
        if trial.get("status") == "prepared":
            directory = Path(trial["directory"])
            records = list((directory / "strix_runs").glob("*/run.json"))
            if len(records) != 1:
                raise ValueError("Cannot establish status/spend of the old in-flight trial")
            run = json.loads(records[0].read_text())
            if run.get("status") != "completed":
                raise ValueError("Old in-flight CLI did not finish; do not infer a clean result")
            start, end = run.get("start_time"), run.get("end_time")
            seconds = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
            findings = records[0].parent / "vulnerabilities.json"
            code = 2 if findings.exists() and json.loads(findings.read_text()) else 0
            trial.update(summarize_trial(directory, code, seconds, BUDGET))
            trial.update(exit_code_inferred_from_completed_record=True, wall_timeout=False)
        attempts.append(trial)
    return attempts


def continuation_order(
    full_order: list[tuple[str, str]], prior: list[dict]
) -> list[tuple[str, str]]:
    successful = {
        (t["asset"], t["arm"])
        for t in prior
        if t.get("status") == "completed" and not t.get("wall_timeout")
    }
    retries = [(t["asset"], t["arm"]) for t in prior if t.get("wall_timeout")]
    pending = [pair for pair in full_order if pair not in successful and pair not in retries]
    return retries + pending


def main() -> None:  # noqa: PLR0912, PLR0915 -- one linear experiment with explicit lifecycle gates
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--images", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--network", required=True)
    parser.add_argument("--deadline-epoch", type=float, required=True)
    parser.add_argument("--prior-experiment", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    images = json.loads(args.images.read_text())
    inputs = {path.stem: path.resolve() for path in args.inputs.glob("*.apk")}
    if len(inputs) != 4 or set(images) != set(ARMS):
        raise ValueError("Expected four APKs and eight verified tool configurations")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    config = output / "cli-config.json"
    full_order = trial_order(sorted(inputs))
    prior = reconcile_prior(args.prior_experiment) if args.prior_experiment else []
    order = continuation_order(full_order, prior) if prior else full_order
    metadata = {
        "model_controls": {},
        "images": images,
        "max_budget_usd_per_trial": BUDGET,
        "maximum_nominal_total_budget_usd": TOTAL_BUDGET,
        "wall_limit_seconds": WALL_LIMIT,
        "seed": 20261212,
        "order": order,
        "full_matrix_order": full_order,
        "prior_attempts": prior,
        "policy_change": (
            "Per-trial wall limit removed; successful originals retained, "
            "interrupted trials rerun fresh."
        )
        if prior
        else None,
        "trials": [],
        "dry_run": args.dry_run,
        "methodology": "2 APK pairs x 8 arms; fixed reference context; blind APK-only sessions",
        "instructions_sha256": sha256(HERE / "instructions.md"),
        "tool_guide_sha256": sha256(HERE / "ghera_tools.md"),
        "android_static_sha256": sha256(ROOT / "strix/skills/technologies/android_static.md"),
        "apk_sha256": {asset: sha256(path) for asset, path in inputs.items()},
    }
    record = output / "experiment.json"
    cost = 0.0
    for attempt in prior:
        spent = attempt.get("llm_usage", {}).get("cost")
        if not isinstance(spent, (int, float)) or not math.isfinite(spent) or spent < 0:
            raise ValueError("Unknown old attempt spend: refusing further model calls")
        cost += spent
    metadata["known_model_cost_usd"] = cost
    try:
        metadata["model_controls"] = freeze_config(args.config, config)
        for index, (asset, arm) in enumerate(order, 1):
            if not args.dry_run and time.time() + 30 > args.deadline_epoch:
                metadata["halt_reason"] = "insufficient time before instance auto-stop safeguard"
                break
            if cost + BUDGET > TOTAL_BUDGET:
                metadata["halt_reason"] = "aggregate spend gate: cannot fit another nominal trial"
                break
            directory = output / f"trial-{index:02d}"
            target = directory / "target"
            target.mkdir(parents=True, exist_ok=False)
            (target / "input.apk").write_bytes(inputs[asset].read_bytes())
            skills = directory / "skills"
            (skills / "custom").mkdir(parents=True)
            (skills / "tooling").mkdir()
            (skills / "custom/ghera_tools.md").write_text((HERE / "ghera_tools.md").read_text())
            for name in ("jadx", "androguard", "apktool"):
                (skills / "tooling" / f"{name}.md").write_text(
                    f"---\nname: {name}\n"
                    "description: See ghera_tools; trial specifies availability.\n"
                    "---\nUse ghera_tools for syntax and respect the trial's enabled-tool list.\n"
                )
            enabled = [] if arm == "empty" else list(arm)
            instructions = (HERE / "instructions.md").read_text() + (
                "\nENABLED TOOLS IN THIS TRIAL: "
                + (
                    ", ".join(
                        {"J": "JADX 1.5.7", "P": "Apktool 3.0.3", "A": "GitHub Androguard 5.0.0"}[t]
                        for t in enabled
                    )
                    if enabled
                    else "NONE of JADX/Apktool/Androguard"
                )
                + ". All others among these three are unavailable and must not be installed.\n"
            )
            (directory / "instructions.md").write_text(instructions)
            copy = directory / "cli-config.json"
            copy.write_text(config.read_text())
            copy.chmod(0o600)
            (directory / "mcp.json").write_text('{"mcpServers": {}}')
            run_id = output.parent.name + f"-trial-{index:02d}"
            env = os.environ.copy()
            env.update(
                STRIX_IMAGE=images[arm]["Id"],
                STRIX_SKILLS_DIR="",
                STRIX_TELEMETRY="false",
                STRIX_SANDBOX_MEM_LIMIT="16g",
                STRIX_SANDBOX_CPUS="8",
                STRIX_SANDBOX_SHM_SIZE="1g",
                STRIX_RUN_ID=run_id,
                STRIX_RUN_TYPE="ghera-feasibility",
                STRIX_DISABLE_PROXY="1",
                STRIX_DOCKER_SANDBOX_NETWORK=args.network,
                PYTHONPATH=str(ROOT),
            )
            command = [
                sys.executable,
                "-c",
                "from strix.interface.main import main; main()",
                "-n",
                "--target",
                str(target),
                "--scope-mode",
                "full",
                "--scan-mode",
                "quick",
                "--max-budget",
                str(BUDGET),
                "--max-turns",
                "80",
                "--skills",
                "android_static,ghera_tools",
                "--instruction-file",
                str(directory / "instructions.md"),
                "--skills-dir",
                str(skills),
                "--config",
                str(copy),
                "--mcp-config",
                str(directory / "mcp.json"),
            ]
            trial = {
                "index": index,
                "asset": asset,
                "arm": arm,
                "directory": str(directory),
                "command": command,
                "container_label": run_id,
                "status": "prepared",
            }
            metadata["trials"].append(trial)
            record.write_text(json.dumps(metadata, indent=2) + "\n")
            print(
                f"Trial {index}/{len(order)}: {asset}, {arm}; spend so far ${cost:.4f}", flush=True
            )
            start = time.monotonic()
            try:
                if args.dry_run:
                    continue
                code, timed_out = launch(command, directory, env, WALL_LIMIT)
                trial.update(summarize_trial(directory, code, time.monotonic() - start, BUDGET))
                trial["wall_timeout"] = timed_out
                trial["input_preserved"] = (
                    sha256(target / "input.apk") == metadata["apk_sha256"][asset]
                )
                spent = trial.get("llm_usage", {}).get("cost")
                if isinstance(spent, (int, float)) and math.isfinite(spent) and spent >= 0:
                    cost += spent
                else:
                    metadata["halt_reason"] = (
                        "unknown trial spend; no further model calls authorized"
                    )
                if not trial["input_preserved"]:
                    metadata["halt_reason"] = "input APK changed"
                if timed_out or code not in (0, 2):
                    trial["review_reasons"].append(
                        "unsuccessful/timeout trial retained; no automatic retry"
                    )
                metadata["known_model_cost_usd"] = cost
                record.write_text(json.dumps(metadata, indent=2) + "\n")
                print(
                    json.dumps(
                        {
                            k: trial.get(k)
                            for k in (
                                "index",
                                "asset",
                                "arm",
                                "status",
                                "exit_code",
                                "reported_findings",
                                "wall_seconds",
                                "wall_timeout",
                            )
                        }
                    )
                    + f" cost={spent}",
                    flush=True,
                )
                if "halt_reason" in metadata:
                    break
            finally:
                copy.unlink(missing_ok=True)
                if not args.dry_run:
                    cleanup_containers(run_id)
        metadata["completed_trial_count"] = sum(
            t.get("status") == "completed" for t in metadata["trials"]
        )
        metadata["attempted_trial_count"] = len(metadata["trials"])
        latest = {(t["asset"], t["arm"]): t for t in prior}
        latest.update({(t["asset"], t["arm"]): t for t in metadata["trials"]})
        metadata["resolved_matrix_cell_count"] = sum(
            t.get("status") == "completed" for t in latest.values()
        )
        metadata["total_attempt_count_including_originals"] = len(prior) + len(metadata["trials"])
        record.write_text(json.dumps(metadata, indent=2) + "\n")
        print(
            "Matrix finished:",
            metadata["completed_trial_count"],
            "completed; cost",
            cost,
            flush=True,
        )
    finally:
        config.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
