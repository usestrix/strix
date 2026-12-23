"""Build all eight images from one common baseline and verify tool presence."""

# Standalone operator script with fixed Docker commands and pinned download origins.
# ruff: noqa: INP001, S603, S607, T201
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import urllib.request
from pathlib import Path


ARMS = ("empty", "J", "P", "A", "JP", "JA", "PA", "JPA")
JADX_URL = "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip"
JADX_SHA = "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"
APKTOOL_URL = "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar"
APKTOOL_SHA = "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423"


def enabled(arm: str) -> list[str]:
    return [] if arm == "empty" else list(arm)


def inspect(image: str) -> dict:
    return json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]


def fetch(url: str, destination: Path, digest: str) -> None:
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 -- pinned HTTPS origins
        blob = response.read()
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f"Artifact hash mismatch: {destination.name}")
    destination.write_bytes(blob)


def build(output: Path, prefix: str) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    context = output / "context"
    context.mkdir()
    fetch(JADX_URL, context / "jadx.zip", JADX_SHA)
    fetch(APKTOOL_URL, context / "apktool.jar", APKTOOL_SHA)
    baseline = inspect("strix-sandbox:android-baseline")
    androguard = inspect("strix-sandbox:android-androguard")
    # BuildKit interprets bare sha256 IDs in FROM as registry names. Freeze them
    # behind experiment-owned local tags, then use IDs for execution/verification.
    baseline_tag, ag_tag = prefix + ":frozen-baseline", prefix + ":frozen-ag-wheels"
    subprocess.run(["docker", "tag", baseline["Id"], baseline_tag], check=True)
    subprocess.run(["docker", "tag", androguard["Id"], ag_tag], check=True)
    dockerfile = context / "Dockerfile"
    dockerfile.write_text(
        f"FROM {baseline_tag}\nUSER root\n"
        "RUN mkdir -p /usr/share/man/man1 && apt-get update && "
        "apt-get install -y --no-install-recommends default-jre-headless && "
        "rm -rf /var/lib/apt/lists/*\nUSER pentester\nWORKDIR /workspace\n"
    )
    common_tag = prefix + ":common"
    with (output / "common.log").open("w") as log:
        subprocess.run(
            ["docker", "build", "-t", common_tag, str(context)],
            stdout=log,
            stderr=subprocess.STDOUT,
            check=True,
        )
    common = inspect(common_tag)
    records = {}
    for arm in ARMS:
        tools = enabled(arm)
        lines = []
        if "A" in tools:
            lines.append(f"FROM {ag_tag} AS ag")
        lines.extend([f"FROM {common_tag}", "USER root"])
        if "J" in tools:
            lines.extend(
                [
                    "COPY jadx.zip /tmp/jadx.zip",
                    "RUN mkdir -p /opt/jadx && unzip -q /tmp/jadx.zip "
                    "'bin/jadx' 'lib/*' LICENSE NOTICE -d /opt/jadx && "
                    "chmod -R a+rX /opt/jadx && chmod 0755 /opt/jadx/bin/jadx && "
                    "ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx && rm /tmp/jadx.zip",
                ]
            )
        if "P" in tools:
            lines.extend(
                [
                    "COPY apktool.jar /opt/apktool/apktool.jar",
                    "RUN printf '#!/bin/sh\\nexec java -Xmx2g -jar "
                    '/opt/apktool/apktool.jar "$@"\\n\' '
                    "> /usr/local/bin/apktool && chmod 0755 /usr/local/bin/apktool",
                ]
            )
        if "A" in tools:
            lines.extend(
                [
                    "COPY --from=ag /opt/androguard-wheels /opt/androguard-wheels",
                    "RUN /app/.venv/bin/pip install --no-deps /opt/androguard-wheels/*.whl && "
                    "/app/.venv/bin/pip install 'axml==0.0.2' 'rich==15.0.0' "
                    "'asn1crypto==1.5.1' 'python-magic==0.4.27' && "
                    "/app/.venv/bin/pip check",
                ]
            )
        lines.extend(["USER pentester", "WORKDIR /workspace"])
        dockerfile.write_text("\n".join(lines) + "\n")
        tag = prefix + ":" + arm.lower()
        print(f"Building arm {arm}: {tools}", flush=True)
        with (output / f"{arm}.log").open("w") as log:
            subprocess.run(
                ["docker", "build", "-t", tag, str(context)],
                stdout=log,
                stderr=subprocess.STDOUT,
                check=True,
            )
        info = inspect(tag)
        if (
            info["RootFS"]["Layers"][: len(common["RootFS"]["Layers"])]
            != common["RootFS"]["Layers"]
        ):
            raise ValueError(f"Arm {arm} does not share the common baseline")
        probe = (
            "import importlib.util,json,shutil;print(json.dumps({"
            "'J':bool(shutil.which('jadx')),'P':bool(shutil.which('apktool')),"
            "'A':importlib.util.find_spec('androguard') is not None}))"
        )
        actual = json.loads(
            subprocess.check_output(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    "/app/.venv/bin/python3",
                    info["Id"],
                    "-c",
                    probe,
                ]
            )
        )
        if actual != {tool: tool in tools for tool in "JPA"}:
            raise ValueError(f"Unexpected tool availability in {arm}: {actual}")
        records[arm] = {
            "tag": tag,
            "Id": info["Id"],
            "RootFS": info["RootFS"],
            "Architecture": info["Architecture"],
            "availability": actual,
        }
        (output / "images.json").write_text(json.dumps(records, indent=2) + "\n")
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prefix", required=True)
    args = parser.parse_args()
    build(args.output, args.prefix)
