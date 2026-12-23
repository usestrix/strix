"""One fresh APK-only Androguard trial through the existing Strix CLI."""

# ruff: noqa: INP001
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "android-jadx"))
from run_ab import freeze_config, inspect_image, prepare_trial, sha256, summarize_trial


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    config = output / "cli-config.json"
    trial = output / "01-C"
    try:
        controls = freeze_config(args.config, config)
        target = prepare_trial(trial, args.apk, "C", config)
        # Make the alternative decompiler explicitly unavailable in discovery too.
        (trial / "skills/tooling/jadx.md").write_text(
            "---\nname: jadx\ndescription: JADX is unavailable in this Androguard trial.\n"
            "---\nJADX is unavailable. Do not install or use it. Use Androguard.\n"
        )
        image = inspect_image(args.image)
        metadata = {
            "apk_sha256": sha256(args.apk),
            "base_commit": "0ac7e0ee646a00a29edbd771ef265141e39dc207",
            "arm": "C",
            "tool": "GitHub Androguard 5.0.0",
            "image": {key: image.get(key) for key in ("Id", "Architecture", "RootFS")},
            "model_controls": controls,
            "max_budget_usd": 5.0,
            "max_turns_per_agent": 80,
            "comparison": (
                "one exploratory trial; historical A/B is not a controlled efficacy comparison"
            ),
            "instructions_sha256": sha256(HERE / "instructions.md"),
            "skill_sha256": {
                "android_static": sha256(ROOT / "strix/skills/technologies/android_static.md"),
                "androguard": sha256(ROOT / "strix/skills/tooling/androguard.md"),
            },
        }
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
            "5",
            "--max-turns",
            "80",
            "--instruction-file",
            str(HERE / "instructions.md"),
            "--skills",
            "android_static,androguard",
            "--skills-dir",
            str(trial / "skills"),
            "--config",
            str(trial / "cli-config.json"),
            "--mcp-config",
            str(trial / "mcp.json"),
        ]
        env = os.environ.copy()
        env.update(
            STRIX_IMAGE=image["Id"],
            STRIX_SKILLS_DIR="",
            STRIX_TELEMETRY="false",
            STRIX_SANDBOX_MEM_LIMIT="16g",
            STRIX_SANDBOX_CPUS="8",
            STRIX_SANDBOX_SHM_SIZE="1g",
            PYTHONPATH=str(ROOT),
        )
        metadata["command"] = command
        record = output / "experiment.json"
        record.write_text(json.dumps(metadata, indent=2) + "\n")
        start = time.monotonic()
        print("Launching one fresh Androguard trial, $5 nominal model cap", flush=True)  # noqa: T201
        with (trial / "scan.log").open("w") as log:
            result = subprocess.run(  # noqa: S603 -- fixed CLI argv, operator-selected paths
                command, cwd=trial, env=env, stdout=log, stderr=subprocess.STDOUT, check=False
            )
        metadata["trial"] = summarize_trial(trial, result.returncode, time.monotonic() - start, 5)
        metadata["trial"]["input_preserved"] = (
            sha256(target / "allsafe.apk") == metadata["apk_sha256"]
        )
        record.write_text(json.dumps(metadata, indent=2) + "\n")
        print(  # noqa: T201
            json.dumps({k: v for k, v in metadata["trial"].items() if k != "llm_usage"}), flush=True
        )
        if result.returncode not in (0, 2) or not metadata["trial"]["input_preserved"]:
            raise SystemExit(
                "Trial failed or input changed; review artifacts, do not automatically retry"
            )
    finally:
        config.unlink(missing_ok=True)
        (trial / "cli-config.json").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
