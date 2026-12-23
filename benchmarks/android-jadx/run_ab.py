"""Run the existing Strix CLI in isolated, alternating APK-only A/B trials."""

# Standalone benchmark CLI, not an importable namespace package.
# ruff: noqa: INP001

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil

# Deliberately launch Docker/Strix using argv (never a host shell).
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from typing import Any

from strix.config.loader import apply_config_override, load_settings


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
BASELINE_SKILL = """---
name: jadx
description: JADX is unavailable in this baseline arm; no tool usage guidance.
---
JADX is unavailable in this arm. Do not install it or load external usage guidance.
Document unavailable decoding coverage and use only permitted installed tools.
"""


def positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def positive_budget(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive USD amount")
    return number


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def trial_order(repeats: int) -> list[str]:
    return [arm for i in range(repeats) for arm in (("A", "B") if i % 2 == 0 else ("B", "A"))]


def inspect_image(image: str) -> dict[str, Any]:
    docker = shutil.which("docker")
    if docker is None:
        raise RuntimeError("Docker executable not found")
    # The image is operator-selected; no shell interpolation.
    result = subprocess.run(  # noqa: S603  # nosec B603
        [docker, "image", "inspect", image], check=True, capture_output=True, text=True
    )
    return json.loads(result.stdout)[0]  # type: ignore[no-any-return]


def verify_images(images: dict[str, str]) -> dict[str, dict[str, Any]]:
    info = {arm: inspect_image(image) for arm, image in images.items()}
    baseline_layers = info["A"]["RootFS"]["Layers"]
    if info["B"]["RootFS"]["Layers"][: len(baseline_layers)] != baseline_layers:
        raise ValueError("A/B images must share the exact baseline filesystem layers")
    for arm, probe in {
        "A": "! command -v jadx",
        "B": 'test "$(jadx --version)" = 1.5.7',
    }.items():
        # Only these fixed probes execute inside the operator-selected sandbox.
        subprocess.run(  # noqa: S603  # nosec B603
            [
                shutil.which("docker") or "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "bash",
                info[arm]["Id"],
                "-lc",
                probe,
            ],
            check=True,
        )
    return {
        arm: {key: item.get(key) for key in ("Id", "RepoDigests", "Architecture", "RootFS")}
        for arm, item in info.items()
    }


def prepare_trial(directory: Path, apk: Path, arm: str, config: Path) -> Path:
    # Every trial gets a fresh input copy, cwd, config, skills override, and run state.
    directory.mkdir(parents=True, exist_ok=False)
    target = directory / "target"
    target.mkdir()
    shutil.copyfile(apk, target / "allsafe.apk")
    skills = directory / "skills"
    (skills / "tooling").mkdir(parents=True)
    # Shadow the built-in JADX guide in A, including its discovery description.
    if arm == "A":
        (skills / "tooling" / "jadx.md").write_text(BASELINE_SKILL, encoding="utf-8")
    config_copy = directory / "cli-config.json"
    # The CLI may persist settings: never point it at the person's real config.
    with config_copy.open("x", encoding="utf-8") as stream:
        config_copy.chmod(0o600)
        stream.write(config.read_text(encoding="utf-8") if config.exists() else '{"env": {}}')
    (directory / "mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    return target


def build_command(directory: Path, arm: str, budget: float, turns: int) -> list[str]:
    skills = "android_static" + (",jadx" if arm == "B" else "")
    return [
        sys.executable,
        "-c",
        "from strix.interface.main import main; main()",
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
        str(HERE / "instructions.md"),
        "--skills",
        skills,
        "--skills-dir",
        str(directory / "skills"),
        "--config",
        str(directory / "cli-config.json"),
        "--mcp-config",
        str(directory / "mcp.json"),
    ]


def summarize_trial(
    directory: Path, exit_code: int, seconds: float, budget: float
) -> dict[str, Any]:
    records = list((directory / "strix_runs").glob("*/run.json"))
    record = json.loads(records[0].read_text()) if len(records) == 1 else {}
    usage = record.get("llm_usage") or {}
    cost = usage.get("cost")
    findings_path = records[0].parent / "vulnerabilities.json" if records else None
    findings = (
        json.loads(findings_path.read_text()) if findings_path and findings_path.exists() else []
    )
    review_reasons = []
    if exit_code not in (0, 2) or record.get("status") != "completed":
        review_reasons.append("failed, stopped, or missing completed run record")
    if cost is None or cost >= 0.9 * budget:
        review_reasons.append("unknown cost or near-budget wrap-up; inspect coverage")
    return {
        "exit_code": exit_code,
        "wall_seconds": round(seconds, 2),
        "run_record": str(records[0]) if len(records) == 1 else None,
        "status": record.get("status"),
        "llm_usage": usage,
        "reported_findings": len(findings),
        "validation": "not manually evaluated",
        "coverage": "manual review required even if status is completed",
        "review_reasons": review_reasons,
    }


def freeze_config(source: Path, destination: Path) -> dict[str, Any]:
    with destination.open("x", encoding="utf-8") as stream:
        destination.chmod(0o600)
        stream.write(source.read_text(encoding="utf-8") if source.exists() else '{"env": {}}')
    # Record only non-secret model controls, resolved with the same config/env
    # precedence as the CLI. This performs no LLM request or config persistence.
    apply_config_override(destination)
    llm = load_settings().llm
    return {
        "model": llm.model,
        "reasoning_effort": llm.reasoning_effort,
        "effort_models": llm.effort_models,
        "api_type": llm.api_type,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new experiment directory")
    parser.add_argument("--baseline-image", default="strix-sandbox:android-baseline")
    parser.add_argument("--jadx-image", default="strix-sandbox:android-jadx")
    parser.add_argument("--config", type=Path, default=Path.home() / ".strix" / "cli-config.json")
    parser.add_argument("--repeats", type=positive_int, default=3, help="trials per arm")
    parser.add_argument("--max-budget", type=positive_budget, default=5.0, help="USD per trial")
    parser.add_argument("--max-turns", type=positive_int, default=80)
    parser.add_argument(
        "--dry-run", action="store_true", help="prepare plan only, no Docker or LLM"
    )
    args = parser.parse_args()
    apk, output = args.apk.expanduser().resolve(), args.output.expanduser().resolve()
    if not apk.is_file() or apk.suffix.lower() != ".apk":
        parser.error("--apk must be an existing APK file")
    if output.exists():
        parser.error("--output must not exist; use fresh state rather than resuming an arm")
    images = {"A": args.baseline_image, "B": args.jadx_image}
    image_info = {} if args.dry_run else verify_images(images)
    output.mkdir(parents=True)
    frozen_config = output / "cli-config.json"
    model_controls = freeze_config(args.config.expanduser(), frozen_config)
    metadata: dict[str, Any] = {
        "apk_sha256": sha256(apk),
        "order": trial_order(args.repeats),
        "images": images,
        "image_info": image_info,
        "instructions_sha256": sha256(HERE / "instructions.md"),
        "skill_sha256": {
            name: sha256(ROOT / "strix" / "skills" / path)
            for name, path in {
                "android_static": "technologies/android_static.md",
                "jadx": "tooling/jadx.md",
            }.items()
        },
        "model_controls": model_controls,
        "sandbox_resource_limits": {
            name: os.environ.get(name)
            for name in ("STRIX_SANDBOX_MEM_LIMIT", "STRIX_SANDBOX_CPUS", "STRIX_SANDBOX_SHM_SIZE")
        },
        "max_budget_usd_per_trial": args.max_budget,
        "max_turns_per_agent": args.max_turns,
        "maximum_nominal_total_budget_usd": 2 * args.repeats * args.max_budget,
        "comparison": "tool availability plus treatment-only JADX usage guidance",
        "dry_run": args.dry_run,
        "trials": [],
    }
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["STRIX_SKILLS_DIR"] = ""
    env["STRIX_TELEMETRY"] = "false"
    for index, arm in enumerate(metadata["order"], start=1):
        directory = output / f"{index:02d}-{arm}"
        target = prepare_trial(directory, apk, arm, frozen_config)
        if sha256(target / "allsafe.apk") != metadata["apk_sha256"]:
            raise ValueError("APK changed while preparing trials")
        command = build_command(directory, arm, args.max_budget, args.max_turns)
        trial: dict[str, Any] = {"arm": arm, "directory": str(directory), "command": command}
        metadata["trials"].append(trial)
        (output / "experiment.json").write_text(json.dumps(metadata, indent=2) + "\n")
        print(f"Trial {index}/{len(metadata['order'])}: {arm} ({directory})", flush=True)  # noqa: T201
        if args.dry_run:
            continue
        # Pin local image IDs so moving tags cannot change subsequent trials.
        env["STRIX_IMAGE"] = image_info[arm]["Id"]
        start = time.monotonic()
        with (directory / "scan.log").open("w") as log:
            # Fixed Strix CLI with operator-selected paths, no host shell.
            result = subprocess.run(  # noqa: S603  # nosec B603
                command, cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT, check=False
            )
        trial.update(
            summarize_trial(directory, result.returncode, time.monotonic() - start, args.max_budget)
        )
        trial["input_preserved"] = sha256(target / "allsafe.apk") == metadata["apk_sha256"]
        (output / "experiment.json").write_text(json.dumps(metadata, indent=2) + "\n")
        if result.returncode not in (0, 2) or not trial["input_preserved"]:
            raise SystemExit(
                f"Trial failed or input changed; inspect {directory / 'scan.log'} before retrying"
            )


if __name__ == "__main__":
    main()
