#!/usr/bin/env python3
"""Standalone Linux worker for the fixed redroid install/launch profile."""

from __future__ import annotations

import hashlib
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
from typing import TYPE_CHECKING, Any
from uuid import uuid4


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
PROFILE = "redroid-smoke-v1"
DEFAULT_IMAGE = "redroid/redroid:16.0.0-latest"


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


def instance_serial(raw: str) -> str:
    match = re.fullmatch(r"127\.0\.0\.1:(\d+)", raw.strip())
    if not match or not 0 < int(match[1]) < 65536:
        raise ValueError("Expected one loopback-only redroid ADB port")
    return f"127.0.0.1:{int(match[1])}"


def connect_device(
    adb: str, serial: str, env: dict[str, str], alive: Callable[[], bool] | None = None
) -> None:
    # Docker publishes the port before Android's ADB daemon is ready.
    deadline = time.monotonic() + 90
    detail = "ADB is not ready"
    while time.monotonic() < deadline:
        try:
            detail = command([adb, "connect", serial], env, 10)
            if detail in {f"connected to {serial}", f"already connected to {serial}"}:
                return
        except (ValueError, subprocess.TimeoutExpired) as exc:
            detail = str(exc)
        if alive is not None and not alive():
            # Android's init exits at once when the Docker host kernel lacks binder.
            raise ValueError(
                "redroid container exited during boot; check that the Docker host kernel "
                "provides Android binder support"
            )
        time.sleep(1)
    raise ValueError(f"Timed out connecting to redroid at {serial}: {detail}")


def start_device(
    docker: str,
    adb: str,
    name: str,
    image: str,
    env: dict[str, str],
    record: dict[str, Any],
    options: Sequence[str] = (),
) -> str:
    """Boot one uniquely named redroid container; return its loopback-only ADB serial."""
    command(
        [
            docker,
            "create",
            "--name",
            name,
            "--privileged",
            "--pull=never",
            "--publish",
            "127.0.0.1::5555",
            "--volume",
            "/data",
            *options,
            "--",
            image,
            "androidboot.use_memfd=1",
            "androidboot.redroid_gpu_mode=guest",
        ],
        env,
        300,
    )
    record["image_id"] = command([docker, "inspect", "--format", "{{.Image}}", name], env)
    command([docker, "start", name], env, 120)
    serial = instance_serial(command([docker, "port", name, "5555/tcp"], env))
    record["serial"] = serial

    def alive() -> bool:
        return command([docker, "inspect", "--format", "{{.State.Running}}", name], env) == "true"

    connect_device(adb, serial, env, alive)
    return serial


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
    docker, adb = shutil.which("docker"), shutil.which("adb")
    if not docker or not adb:
        result["errors"].append(
            "Device profile needs a redroid worker with docker and adb on PATH."
        )
        return result
    group = "strix" + uuid4().hex[:16]
    env = dict(os.environ)
    image = env.get("STRIX_ANDROID_IMAGE", DEFAULT_IMAGE)
    result.update(group=group, image=image, status="incomplete")
    try:
        serial = start_device(docker, adb, group, image, env, result)
        device_checks([adb, "-s", serial], env, apk, package, result)
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.TimeoutExpired) as exc:
        result["errors"].append(str(exc))
    finally:
        if connected := result.get("serial"):
            try:
                command([adb, "disconnect", connected], env)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                result["errors"].append(f"Could not disconnect {connected}: {exc}")
        try:
            command([docker, "rm", "--force", "--volumes", group], env, 120)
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
