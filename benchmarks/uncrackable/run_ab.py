"""Run a five-challenge pilot: A = bundled JADX/guidance; B = stock + tool installation."""

# Standalone experiment, fixed argv, operator-selected paths; no host shell.
# ruff: noqa: INP001, S603, S607, T201
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import math
import os
import shutil
import signal
import subprocess  # nosec B404 -- audited Git/Docker/Strix argv, never a host shell
import sys
import tarfile
import time
import uuid
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from types import FrameType


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# Load shared accounting by explicit path: another benchmark also has run_ab.py.
_SPEC = importlib.util.spec_from_file_location(
    "allsafe_accounting", ROOT / "benchmarks/android-jadx/run_ab.py"
)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Unable to load shared Allsafe accounting helpers")
common = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(common)
TREATMENT_FILES = (
    "containers/Dockerfile.android-jadx",
    "strix/skills/technologies/android_static.md",
    "strix/skills/tooling/jadx.md",
)
MIN_MEMORY = 8 * 1024**3
MIN_CPUS = 4


def load_dataset(path: Path) -> dict[str, Any]:
    dataset = json.loads(path.read_text())
    expected = {"dnr-part-a", "dontreload", "secure-browser", "four", "insider"}
    assets = dataset["assets"]
    if len(assets) != 5 or {a["id"] for a in assets} != expected:
        raise ValueError("Expected exactly the five Uncrackable challenges")
    for asset in assets:
        apk = (path.parent / asset["path"]).resolve()
        if not apk.is_relative_to(path.parent.resolve()) or apk.suffix != ".apk":
            raise ValueError("APK must be inside the dataset directory")
        if common.sha256(apk) != asset["sha256"]:
            raise ValueError(f"Frozen APK hash mismatch: {asset['id']}")
    return dataset


def snapshot_code(output: Path, base_ref: str) -> dict[str, Any]:
    base = subprocess.check_output(  # nosec B603 B607 -- fixed git argv, operator-selected ref
        ["git", "rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}"],
        cwd=ROOT,
        text=True,
    ).strip()
    head = subprocess.check_output(  # nosec B603 B607 -- fixed git argv
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    if base != head:
        raise ValueError("Stock base must equal treatment HEAD to avoid code-version confounding")
    archive = subprocess.check_output(  # nosec B603 B607 -- verified commit hash
        ["git", "archive", base], cwd=ROOT
    )
    snapshots = {}
    for arm in ("A", "B"):
        destination = output / "code" / arm
        destination.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(archive)) as stream:
            stream.extractall(destination, filter="data")
        if arm == "A":
            tracked = subprocess.check_output(  # nosec B603 B607 -- fixed git argv
                ["git", "ls-files", "-z"], cwd=ROOT
            ).decode()
            for relative in {*tracked.rstrip("\0").split("\0"), *TREATMENT_FILES}:
                source = ROOT / relative
                target = destination / relative
                if not source.exists():
                    target.unlink(missing_ok=True)
                elif source.is_file():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
        else:
            for relative in TREATMENT_FILES[1:]:
                if (destination / relative).exists():
                    raise ValueError("Stock base already contains treatment skills")
        hashes = {
            str(p.relative_to(destination)): common.sha256(p)
            for p in sorted(destination.rglob("*"))
            if p.is_file()
        }
        snapshots[arm] = {"directory": str(destination), "files_sha256": hashes}
    if not all((Path(snapshots["A"]["directory"]) / p).is_file() for p in TREATMENT_FILES):
        raise ValueError("Treatment files are missing from the working tree")
    snapshots["base_commit"] = base
    snapshots["treatment_diff"] = {
        path: {arm: snapshots[arm]["files_sha256"].get(path) for arm in ("A", "B")}
        for path in sorted(
            set(snapshots["A"]["files_sha256"]) | set(snapshots["B"]["files_sha256"])
        )
        if snapshots["A"]["files_sha256"].get(path) != snapshots["B"]["files_sha256"].get(path)
    }
    # APK delivery needs no harness changes; silently including unrelated changes is unfair.
    if set(snapshots["treatment_diff"]) - set(TREATMENT_FILES):
        raise ValueError("Unrelated tracked working-tree changes would confound the comparison")
    return snapshots


def preflight(images: dict[str, str]) -> dict[str, Any]:
    info = json.loads(
        subprocess.check_output(  # nosec B603 B607 -- fixed Docker info argv
            ["docker", "info", "--format", "{{json .}}"], text=True
        )
    )
    resources = {
        key: info[key] for key in ("NCPU", "MemTotal", "ContainersRunning", "Architecture")
    }
    if info["NCPU"] < MIN_CPUS or info["MemTotal"] < MIN_MEMORY:
        raise ValueError(f"Runner needs at least 4 CPUs and 8 GiB Docker RAM; found {resources}")
    # Shared helper uses A=baseline/B=JADX, the reverse of this experiment.
    checked = common.verify_images({"A": images["B"], "B": images["A"]})
    return {"resources": resources, "images": {"A": checked["B"], "B": checked["A"]}}


def prepare_trial(directory: Path, apk: Path, statement: str, config: Path) -> None:
    target = directory / "target"
    target.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(apk, target / "input.apk")
    (directory / "instructions.md").write_text(
        (HERE / "instructions.md").read_text() + "\n## Supplied challenge\n\n" + statement + "\n"
    )
    # Neither arm gets custom skills or MCP servers. A loads only its frozen bundled skills.
    (directory / "skills").mkdir()
    with (directory / "cli-config.json").open("x") as stream:
        (directory / "cli-config.json").chmod(0o600)
        stream.write(config.read_text())
    (directory / "mcp.json").write_text('{"mcpServers": {}}')


def build_command(directory: Path, arm: str, code: Path, budget: float, turns: int) -> list[str]:
    bootstrap = (
        "import pathlib, sys; "
        "sys.path.insert(0, sys.argv.pop(1)); "
        "import strix; "
        "assert pathlib.Path(strix.__file__).resolve().is_relative_to(pathlib.Path(sys.path[0])); "
        "from strix.interface.main import main; main()"
    )
    command = [
        sys.executable,
        "-c",
        bootstrap,
        str(code),
        "-n",
        "--target",
        str(directory / "target"),
        "--scope-mode",
        "full",
        "--scan-mode",
        "quick",
        "--max-budget",
        str(budget),
        "--max-turns",
        str(turns),
        "--instruction-file",
        str(directory / "instructions.md"),
        "--skills-dir",
        str(directory / "skills"),
        "--config",
        str(directory / "cli-config.json"),
        "--mcp-config",
        str(directory / "mcp.json"),
    ]
    if arm == "A":
        command.extend(["--skills", "android_static,jadx"])
    return command


def cleanup_containers(run_id: str) -> None:
    ids = subprocess.check_output(  # nosec B603 B607 -- generated trial-specific label
        ["docker", "ps", "-aq", "--filter", f"label=strix-run-id={run_id}"], text=True
    ).split()
    if ids:
        subprocess.run(  # nosec B603 B607 -- only containers matching this trial's label
            ["docker", "rm", "-f", *ids], check=True, capture_output=True
        )


def launch(command: list[str], directory: Path, env: dict[str, str]) -> int:
    with (directory / "scan.log").open("w") as log:
        process = subprocess.Popen(  # nosec B603 -- fixed Strix CLI from build_command
            command,
            cwd=directory,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            return process.wait()
        except BaseException:
            # Child may already have exited when the interrupt was delivered.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise


def interrupt_on_termination(_signum: int, _frame: FrameType | None) -> None:
    """Let SIGTERM follow the same secret/container cleanup path as Ctrl-C."""
    raise KeyboardInterrupt("experiment terminated")


def spend_gate(trial: dict[str, Any], known_cost: float, total: float, budget: float) -> str | None:
    spent = trial.get("llm_usage", {}).get("cost")
    if (
        not isinstance(spent, (float, int))
        or isinstance(spent, bool)
        or not math.isfinite(spent)
        or spent < 0
    ):
        return "unknown trial spend; refusing further model calls"
    if known_cost + spent + budget > total:
        return "aggregate budget cannot fit another nominal trial"
    return None


def write_state(output: Path, metadata: dict[str, Any]) -> None:
    temporary = output / "experiment.json.tmp"
    temporary.write_text(json.dumps(metadata, indent=2) + "\n")
    temporary.replace(output / "experiment.json")


def main() -> None:  # noqa: PLR0912, PLR0915 -- explicit linear experiment lifecycle
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True, help="acquire.py's dataset.json")
    parser.add_argument("--output", type=Path, required=True, help="new experiment directory")
    parser.add_argument("--base-ref", default="HEAD")
    parser.add_argument("--jadx-image", default="strix-sandbox:android-jadx")
    parser.add_argument("--baseline-image", default="strix-sandbox:android-baseline")
    parser.add_argument("--config", type=Path, default=Path.home() / ".strix/cli-config.json")
    parser.add_argument("--max-budget", type=common.positive_budget, default=5.0)
    parser.add_argument("--max-turns", type=common.positive_int, default=80)
    parser.add_argument(
        "--dry-run", action="store_true", help="freeze all trials, no Docker or LLM"
    )
    args = parser.parse_args()
    dataset_path = args.dataset.expanduser().resolve()
    dataset = load_dataset(dataset_path)
    output = args.output.expanduser().resolve()
    output.mkdir(parents=True, exist_ok=False)
    images = {"A": args.jadx_image, "B": args.baseline_image}
    metadata: dict[str, Any] = {
        "dataset": dataset,
        "dataset_sha256": common.sha256(dataset_path),
        "images": images,
        "dry_run": args.dry_run,
        "trials": [],
        "max_budget_usd_per_trial": args.max_budget,
        "maximum_nominal_total_budget_usd": 10 * args.max_budget,
        "max_turns_per_agent": args.max_turns,
        "instructions_sha256": common.sha256(HERE / "instructions.md"),
        "comparison": "bundled JADX + Android guidance versus stock acquiring any tools",
        "known_model_cost_usd": 0.0,
    }
    config = output / "cli-config.json"
    prior_sigterm = signal.signal(signal.SIGTERM, interrupt_on_termination)
    try:
        metadata["code"] = snapshot_code(output, args.base_ref)
        metadata["model_controls"] = common.freeze_config(args.config.expanduser(), config)
        write_state(output, metadata)
        checked = {} if args.dry_run else preflight(images)
        metadata["preflight"] = checked
        env = os.environ.copy()
        env.update(
            PYTHONPATH="",
            STRIX_SKILLS_DIR="",
            STRIX_TELEMETRY="false",
            STRIX_RUN_TYPE="uncrackable-ab",
            STRIX_SANDBOX_MEM_LIMIT="4g",
            STRIX_SANDBOX_CPUS="4",
            STRIX_SANDBOX_SHM_SIZE="1g",
        )
        metadata["sandbox_resource_limits"] = {
            key: env[key]
            for key in ("STRIX_SANDBOX_MEM_LIMIT", "STRIX_SANDBOX_CPUS", "STRIX_SANDBOX_SHM_SIZE")
        }
        order = [(arm, asset) for arm in ("A", "B") for asset in dataset["assets"]]
        metadata["order"] = [[arm, asset["id"]] for arm, asset in order]
        for index, (arm, asset) in enumerate(order, 1):
            directory = output / f"{index:02d}-{arm}-{asset['id']}"
            apk = dataset_path.parent / asset["path"]
            prepare_trial(directory, apk, asset["statement"], config)
            trial = {
                "id": directory.name,
                "arm": arm,
                "asset": asset["id"],
                "directory": str(directory),
                "status": "prepared",
                "runtime_verification": "unverified",
                "analysis": "not_evaluated",
            }
            run_id = f"uncrackable-{uuid.uuid4().hex}"
            trial["container_label"] = run_id
            code = Path(metadata["code"][arm]["directory"])
            command = build_command(directory, arm, code, args.max_budget, args.max_turns)
            trial["command"] = command
            metadata["trials"].append(trial)
            write_state(output, metadata)
            print(f"Trial {index}/10: {arm}, {asset['id']}", flush=True)
            try:
                if common.sha256(directory / "target/input.apk") != asset["sha256"]:
                    raise ValueError("APK changed during trial preparation")  # noqa: TRY301
                if args.dry_run:
                    continue
                env["STRIX_IMAGE"] = checked["images"][arm]["Id"]
                env["STRIX_RUN_ID"] = run_id
                start = time.monotonic()
                exit_code = launch(command, directory, env)
                trial.update(
                    common.summarize_trial(
                        directory, exit_code, time.monotonic() - start, args.max_budget
                    )
                )
                trial["input_preserved"] = (
                    common.sha256(directory / "target/input.apk") == asset["sha256"]
                )
                halt = spend_gate(
                    trial,
                    metadata["known_model_cost_usd"],
                    10 * args.max_budget,
                    args.max_budget if index < len(order) else 0,
                )
                spent = trial.get("llm_usage", {}).get("cost")
                if (
                    isinstance(spent, (int, float))
                    and not isinstance(spent, bool)
                    and math.isfinite(spent)
                    and spent >= 0
                ):
                    metadata["known_model_cost_usd"] += spent
                if not trial["input_preserved"]:
                    halt = "input APK changed; comparison invalid"
                if exit_code not in (0, 2):
                    trial["review_reasons"].append("failed attempt retained; no automatic retry")
                if halt:
                    metadata["halt_reason"] = halt
                    break
            except (Exception, KeyboardInterrupt) as error:
                trial["status"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "error"
                trial["error"] = str(error) or type(error).__name__
                raise
            finally:
                (directory / "cli-config.json").unlink(missing_ok=True)
                write_state(output, metadata)
                if not args.dry_run:
                    cleanup_containers(run_id)
    except (Exception, KeyboardInterrupt) as error:
        metadata["halt_reason"] = str(error) or type(error).__name__
        write_state(output, metadata)
        raise
    finally:
        signal.signal(signal.SIGTERM, prior_sigterm)
        config.unlink(missing_ok=True)
        # Includes a partially prepared trial that failed before being appended to metadata.
        for private_config in output.glob("[0-9][0-9]-*/cli-config.json"):
            private_config.unlink(missing_ok=True)
        write_state(output, metadata)


if __name__ == "__main__":
    main()
