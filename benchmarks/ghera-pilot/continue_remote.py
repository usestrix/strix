"""Replace only the paused experiment controller after its current CLI finishes."""

# Fixed experiment paths/units supplied by the operator; no background-job polling.
# ruff: noqa: INP001, S603, S607, T201
from __future__ import annotations

import argparse
import os
import select
import signal
import subprocess
import time
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--controller-pid", type=int, required=True)
    parser.add_argument("--cli-pid", type=int, required=True)
    parser.add_argument("--network", required=True)
    args = parser.parse_args()
    controller = Path(f"/proc/{args.controller_pid}/cmdline").read_bytes().split(b"\0")
    assert any(x.endswith(b"/ghera-pilot/run_matrix.py") for x in controller)
    assert str(args.original / "comparison").encode() in controller
    # pidfd/select waits for process exit without sleeping or repeated status reads.
    try:
        fd = os.pidfd_open(args.cli_pid)
    except ProcessLookupError:
        fd = None
    if fd is not None:
        try:
            cli = Path(f"/proc/{args.cli_pid}/cmdline").read_bytes().split(b"\0")
            if b"from strix.interface.main import main; main()" in cli:
                assert any(str(args.original / "comparison").encode() in x for x in cli)
                print("Waiting for the original in-flight CLI to finish naturally", flush=True)
                select.select([fd], [], [])
        finally:
            os.close(fd)
    print("In-flight CLI finished; replacing the suspended controller, not artifacts", flush=True)
    os.kill(args.controller_pid, signal.SIGTERM)
    os.kill(args.controller_pid, signal.SIGCONT)
    subprocess.run(["sudo", "systemctl", "stop", "strix-ghera-feasibility-pilot"], check=False)
    network_created = False
    root = Path("/home/ec2-user/strix-experiment/repo")
    try:
        subprocess.run(
            [
                "docker",
                "network",
                "create",
                "--internal",
                "--label",
                "strix-experiment=ghera-feasibility-continuation",
                args.network,
            ],
            check=True,
        )
        network_created = True
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        deadline = time.time() - uptime + 4 * 3600 - 600
        command = [
            str(root / ".venv/bin/python"),
            str(root / "benchmarks/ghera-pilot/run_matrix.py"),
            "--inputs",
            str(args.original / "inputs"),
            "--images",
            str(args.original / "images-ready/images.json"),
            "--output",
            str(args.output / "comparison"),
            "--config",
            str(args.output / "remote-config.json"),
            "--network",
            args.network,
            "--deadline-epoch",
            str(deadline),
            "--prior-experiment",
            str(args.original / "comparison/experiment.json"),
        ]
        result = subprocess.run(command, cwd=root, check=False)
        if result.returncode:
            raise SystemExit(result.returncode)
        (args.output / "finished-at.txt").write_text(str(time.time()) + "\n")
    finally:
        (args.output / "remote-config.json").unlink(missing_ok=True)
        for config in (args.output / "comparison").glob("**/cli-config.json"):
            config.unlink(missing_ok=True)
        if network_created:
            subprocess.run(
                ["docker", "network", "rm", args.network],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


if __name__ == "__main__":
    main()
