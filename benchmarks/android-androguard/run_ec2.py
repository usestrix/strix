"""Stage, execute and retrieve one experiment on the already-running EC2 host.

Operator helper for this experiment, not part of the Strix engine. Never starts,
stops, or terminates an instance. Run only after checking its current public IP.
"""
# Standalone operator helper: fixed SSH/SCP commands, fixed host, generated paths;
# print only job status/metrics, never credential contents.
# ruff: noqa: INP001, S603, S607, T201

import datetime
import json
import pathlib
import subprocess
import tarfile


root = pathlib.Path(__file__).resolve().parents[2]
stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
run = root / ".benchmarks" / ("ec2-android-androguard-" + stamp)
run.mkdir()
old = root / ".benchmarks/ec2-android-jadx-20261212T010017Z"
repo = "/home/ec2-user/strix-experiment/repo"
remote = "/home/ec2-user/strix-experiment/androguard-" + stamp
opts = [
    "-i",
    str(old / "ssh-key"),
    "-o",
    "IdentitiesOnly=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UserKnownHostsFile=" + str(old / "known_hosts"),
    "-o",
    "HostKeyAlias=18.232.113.215",
    "-o",
    "ConnectTimeout=20",
    "-o",
    "ServerAliveInterval=30",
    "-o",
    "ServerAliveCountMax=6",
]
host = "ec2-user@18.232.166.180"
unit = "strix-androguard-" + stamp.lower()
(run / "handoff.json").write_text(
    json.dumps(
        {
            "instance_id": "i-0891b179909cc77e0",
            "public_ip": "18.232.166.180",
            "remote_run": remote,
            "unit": unit,
            "nominal_model_budget_usd": 5,
            "notes": "host-side offline-smoke timeout; no model-trial retry",
        },
        indent=2,
    )
    + "\n"
)
files = [
    "containers/Dockerfile.android-androguard",
    "strix/skills/tooling/androguard.md",
    "benchmarks/android-androguard/instructions.md",
    "benchmarks/android-androguard/run_trial.py",
    "benchmarks/android-androguard/run-remote.sh",
    "benchmarks/android-androguard/smoke.py",
]
with tarfile.open(run / "overlay.tar.gz", "w:gz") as bundle:
    for filename in files:
        bundle.add(root / filename, arcname=filename)
subprocess.run(["ssh", *opts, host, f"mkdir -p {remote}"], check=True)
subprocess.run(
    ["scp", *opts, str(run / "overlay.tar.gz"), host + ":" + remote + "/overlay.tar.gz"], check=True
)
subprocess.run(
    ["scp", *opts, str(old / "remote-config.json"), host + ":" + remote + "/remote-config.json"],
    check=True,
)
subprocess.run(
    [
        "ssh",
        *opts,
        host,
        f"chmod 600 {remote}/remote-config.json && tar -xzf {remote}/overlay.tar.gz -C {repo}",
    ],
    check=True,
)
(root / ".benchmarks/androguard-current-path.txt").write_text(str(run) + "\n")
cmd = (
    f"sudo systemd-run --unit={unit} --uid=ec2-user --property=WorkingDirectory={repo} "
    f"--property=StandardOutput=append:{remote}/run.log "
    f"--property=StandardError=append:{remote}/run.log --wait --collect "
    f"/bin/bash {repo}/benchmarks/android-androguard/run-remote.sh {remote}"
)
with (run / "launcher.log").open("w") as log:
    result = subprocess.run(
        ["ssh", *opts, host, cmd], stdout=log, stderr=subprocess.STDOUT, check=False
    )
print("Remote job exit:", result.returncode, flush=True)
with (run / "results.tar.gz").open("xb") as archive:
    result2 = subprocess.run(
        [
            "ssh",
            *opts,
            host,
            f"cd {remote} && tar --exclude=cli-config.json --exclude=remote-config.json "
            "--exclude=__pycache__ --exclude=overlay.tar.gz --exclude=build-context -czf - .",
        ],
        stdout=archive,
        check=False,
    )
if result2.returncode:
    raise SystemExit("Download failed; remote results retained")
with tarfile.open(run / "results.tar.gz", "r:gz") as bundle:
    bundle.extractall(run / "downloaded", filter="data")
print("Downloaded:", run / "downloaded", flush=True)
for filename in ["run.log", "smoke.log"]:
    path = run / "downloaded" / filename
    if path.exists():
        print(filename, path.read_text(errors="replace")[-4500:])
path = run / "downloaded/comparison/experiment.json"
if path.exists():
    data = json.loads(path.read_text())
    trial = data.get("trial", {})
    print(
        "Trial:",
        json.dumps({k: v for k, v in trial.items() if k != "llm_usage"}, indent=2),
        flush=True,
    )
    print("Cost:", trial.get("llm_usage", {}).get("cost"), flush=True)
else:
    path = run / "downloaded/build.log"
    if path.exists():
        print("Build tail:", path.read_text(errors="replace")[-6500:], flush=True)
