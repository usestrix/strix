#!/usr/bin/env python3
"""Standalone Linux worker for the fixed Cuttlefish install/launch profile."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4


PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
PROFILE = "cuttlefish-smoke-v1"


def initial_result() -> dict[str, Any]:
    return {
        "profile": PROFILE,
        "status": "not_run",
        "checks": dict.fromkeys(
            ("boot", "install", "launch", "permissions", "crash_sample"), "not_run"
        ),
        "errors": [],
    }


def command(args: list[str], env: dict[str, str], timeout: int = 30) -> str:
    proc = subprocess.run(  # noqa: S603 -- fixed profile, no shell
        args,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if proc.returncode:
        detail = (proc.stderr or proc.stdout).decode(errors="replace").strip()[-800:]
        raise ValueError(f"{Path(args[0]).name} exited {proc.returncode}: {detail}")
    return proc.stdout.decode(errors="replace").strip()


def instance_serial(raw: str, group: str) -> str:
    created = json.loads(raw)
    if created["group_name"] != group or len(created["instances"]) != 1:
        raise ValueError("Unexpected instance group returned by podcvd")
    instance = created["instances"][0]
    host = urlsplit(str(instance["web_access"])).hostname or ""
    port = int(instance["adb_port"])
    if not 0 < port < 65536:
        raise ValueError("Invalid instance ADB port")
    return f"{ipaddress.IPv4Address(host)}:{port}"


def wait_for_boot(adb: list[str], env: dict[str, str]) -> dict[str, Any]:
    """Wait for Android services, not just an ADB transport, and record the image."""

    def call(*args: str, timeout: int = 30) -> str:
        return command([*adb, *args], env, timeout)

    call("wait-for-device", timeout=90)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if call("shell", "getprop", "sys.boot_completed") == "1" and "package:" in call(
            "shell", "pm", "path", "android"
        ):
            break
        time.sleep(1)
    else:
        raise ValueError("Timed out waiting for Android package manager")
    return {
        "fingerprint": call("shell", "getprop", "ro.build.fingerprint"),
        "abis": call("shell", "getprop", "ro.product.cpu.abilist").split(","),
        "sdk": call("shell", "getprop", "ro.build.version.sdk"),
    }


def device_checks(
    adb: list[str], env: dict[str, str], apk: Path, package: str, result: dict[str, Any]
) -> None:
    def call(*args: str, timeout: int = 30) -> str:
        return command([*adb, *args], env, timeout)

    checks = result["checks"]
    checks["boot"] = "failed"
    result.update(wait_for_boot(adb, env))
    checks["boot"] = "passed"
    checks["install"] = "failed"
    if f"package:{package}" in call("shell", "pm", "list", "packages", package).splitlines():
        raise ValueError("Package already present on baseline image; clean install not possible")
    install = call("install", str(apk), timeout=120)
    if "Success" not in install.splitlines():
        raise ValueError(f"APK installation failed: {install[-400:]}")
    checks["install"] = "passed"
    checks["launch"] = "failed"
    launch = call(
        "shell",
        "am",
        "start",
        "-W",
        "-a",
        "android.intent.action.MAIN",
        "-c",
        "android.intent.category.LAUNCHER",
        "-p",
        package,
    )
    if "Status: ok" not in launch.splitlines() or not re.search(
        rf"^Activity: {re.escape(package)}/", launch, re.M
    ):
        raise ValueError("No successful launcher activity observed for the installed package")
    checks["launch"] = "passed"
    checks["permissions"] = "failed"
    permissions = call("shell", "dumpsys", "package", package)
    if f"Package [{package}]" not in permissions:
        raise ValueError("No package-specific permission record available")
    result["granted_permissions"] = sorted(
        set(re.findall(r"^\s+([\w.]+): granted=true\b", permissions, re.M))
    )
    checks["permissions"] = "observed"
    time.sleep(2)
    checks["crash_sample"] = "failed"
    crash = call("logcat", "-b", "crash", "-d", "-s", "AndroidRuntime:E")
    result["java_crash_observed"] = bool(
        re.search(rf"\bProcess: {re.escape(package)}(?::[\w.]+)?, PID:", crash)
    )
    checks["crash_sample"] = "observed"
    if result["java_crash_observed"]:
        raise ValueError("An app-process Java crash was observed after launch")


def run_device(apk: Path, package: str) -> dict[str, Any]:
    result = initial_result()
    if not PACKAGE.fullmatch(package):
        raise ValueError("Invalid Android application ID")
    cvd, adb = shutil.which("podcvd"), shutil.which("adb")
    if not cvd or not adb or not Path("/dev/kvm").exists():
        result["errors"].append(
            "Device profile needs a Linux KVM worker with podcvd and adb on PATH."
        )
        return result
    for key in ("ANDROID_HOST_OUT", "ANDROID_PRODUCT_OUT"):
        if (
            not os.environ.get(key)
            or not Path(os.environ[key]).is_absolute()
            or not Path(os.environ[key]).is_dir()
        ):
            result["errors"].append(
                f"Set {key} to the extracted pinned AOSP build directory on the worker."
            )
            return result
    group = "strix" + uuid4().hex[:16]
    env = {**os.environ, "PODCVD_CLIENT_ID": group}
    selector = [cvd, f"--group_name={group}"]
    result.update(group=group, status="incomplete")
    try:
        raw = command(
            [
                *selector,
                "create",
                f"--base_directory={apk.parent / 'device-state'}",
                "--report_anonymous_usage_stats=n",
            ],
            env,
            300,
        )
        device_checks([adb, "-s", instance_serial(raw, group)], env, apk, package, result)
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.TimeoutExpired) as exc:
        result["errors"].append(str(exc))
    finally:
        try:
            command([*selector, "remove"], env, 120)
            result["cleanup"] = "removed"
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            result["cleanup"] = "unconfirmed"
            result["errors"].append(f"Could not confirm removal of {group}: {exc}")
    if not result["errors"]:
        result["status"] = "completed"
    return result


def main() -> None:
    """SSH transport: validated package and digest as arguments, APK bytes on stdin."""
    if (
        len(sys.argv) != 3
        or not PACKAGE.fullmatch(sys.argv[1])
        or not re.fullmatch("[a-f0-9]{64}", sys.argv[2])
    ):
        sys.exit("Usage: strix-android-worker PACKAGE SHA256 < app.apk")

    def interrupt(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    with TemporaryDirectory() as temp:
        apk = Path(temp) / "app.apk"
        digest = hashlib.sha256()
        with apk.open("wb") as dst:
            while chunk := sys.stdin.buffer.read(1024 * 1024):
                if dst.tell() + len(chunk) > 512 * 1024 * 1024:
                    sys.exit("APK exceeds 512 MiB limit")
                dst.write(chunk)
                digest.update(chunk)
        if sys.argv[2] != digest.hexdigest():
            sys.exit("Incomplete APK transfer or digest mismatch")
        result = run_device(apk, sys.argv[1])
        result["sha256"] = digest.hexdigest()
        sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
