"""Operator-only tool smoke on all four APKs; no output is supplied to agents."""

# ruff: noqa: INP001, S603, S607, T201
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--images", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    images = json.loads(args.images.read_text())
    results = []
    for apk in sorted(args.inputs.glob("*.apk")):
        for tool in ("J", "P", "A"):
            out = args.output / apk.stem / tool
            out.mkdir(parents=True)
            if tool == "J":
                command = [
                    "/opt/jadx/bin/jadx",
                    "--threads-count",
                    "1",
                    "-d",
                    "/output/decompiled",
                    "/input.apk",
                ]
            elif tool == "P":
                command = ["/usr/local/bin/apktool", "d", "-o", "/output/decoded", "/input.apk"]
            else:
                script = (
                    "from androguard import Application;from pathlib import Path;import json;"
                    "a=Application('/input.apk');s=a.summary();"
                    "Path('/output/manifest.xml').write_text(a.get_manifest_xml());"
                    "n=a.decompile_apk_to_dir('/output/decompiled',only_package=s['package']);"
                    "s['classes_written']=n;Path('/output/summary.json').write_text(json.dumps(s,indent=2));print(s)"
                )
                command = ["/app/.venv/bin/python3", "-u", "-c", script]
            name = f"ghera-smoke-{apk.stem}-{tool.lower()}"
            start = time.monotonic()
            try:
                with (out / "tool.log").open("w") as log:
                    result = subprocess.run(
                        [
                            "docker",
                            "run",
                            "--name",
                            name,
                            "--rm",
                            "--network",
                            "none",
                            "--memory",
                            "8g",
                            "--cpus",
                            "4",
                            "-e",
                            "JADX_OPTS=-Xms128m -Xmx2g",
                            "--mount",
                            f"type=bind,source={apk.resolve()},target=/input.apk,readonly",
                            "--mount",
                            f"type=bind,source={out.resolve()},target=/output",
                            "--entrypoint",
                            command[0],
                            images[tool]["Id"],
                            *command[1:],
                        ],
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        timeout=150,
                        check=False,
                    )
                allowed = (0, 3) if tool == "J" else (0,)
                java = len(list(out.rglob("*.java")))
                smali = len(list(out.rglob("*.smali")))
                app_java = sum("edu/ksu/cs/benign" in p.as_posix() for p in out.rglob("*.java"))
                app_smali = sum("edu/ksu/cs/benign" in p.as_posix() for p in out.rglob("*.smali"))
                manifests = list(out.rglob("AndroidManifest.xml")) + list(out.rglob("manifest.xml"))
                ok = (
                    result.returncode in allowed
                    and bool(manifests)
                    and (app_java > 0 if tool != "P" else app_smali > 0)
                )
                results.append(
                    {
                        "asset": apk.stem,
                        "tool": tool,
                        "exit_code": result.returncode,
                        "wall_seconds": round(time.monotonic() - start, 2),
                        "java_files": java,
                        "smali_files": smali,
                        "app_java_files": app_java,
                        "app_smali_files": app_smali,
                        "passed": ok,
                    }
                )
                (args.output / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
                print(results[-1], flush=True)
                if not ok:
                    raise SystemExit("Tool smoke failed; no model trials should run")
            finally:
                subprocess.run(
                    ["docker", "rm", "-f", name],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )


if __name__ == "__main__":
    main()
