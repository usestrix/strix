"""Boot one disposable Android Emulator (AVD) or attach to an existing ADB device."""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any


AVD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
GPU_MODE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SNAPSHOT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HOST_PORT_RE = re.compile(r"^[A-Za-z0-9._-]+:\d{1,5}$")

EMULATOR_PORT_MIN = 5554
EMULATOR_PORT_MAX = 5680
BOOT_TIMEOUT_S = 180

EMU_ALLOWED_COMMANDS = frozenset(
    {"geo", "sms", "finger", "sensor", "power", "network", "gsm", "rotate"}
)


def validate_avd_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or not AVD_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"Configure a valid Android AVD name (letters, digits, '.', '_', '-'), got {name!r}"
        )
    return cleaned


def validate_serial(serial: str) -> str:
    cleaned = serial.strip()
    if not cleaned or not SERIAL_RE.fullmatch(cleaned):
        raise ValueError(f"Configure a valid ADB device serial, got {serial!r}")
    return cleaned


def validate_gpu(gpu: str) -> str:
    cleaned = gpu.strip()
    if not cleaned or not GPU_MODE_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid Android emulator GPU mode: {gpu!r}")
    return cleaned


def validate_snapshot(snapshot: str | None) -> str | None:
    if snapshot is None:
        return None
    cleaned = snapshot.strip()
    if not cleaned:
        return None
    if not SNAPSHOT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid Android AVD snapshot name: {snapshot!r}")
    return cleaned


def find_sdk_tool(configured: str, *, sdk_subdir: str, env: dict[str, str]) -> str:
    """Locate an Android SDK executable on PATH or under standard SDK roots."""
    if found := shutil.which(configured, path=env.get("PATH")):
        return found
    candidate_path = Path(configured).expanduser()
    if candidate_path.is_file():
        return str(candidate_path.resolve())
    if "/" in configured or "\\" in configured:
        return ""
    roots = [
        Path(raw).expanduser()
        for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT")
        if (raw := env.get(var, "").strip())
    ]
    home = Path.home()
    roots.extend(
        [
            home / "Library" / "Android" / "sdk",
            home / "Android" / "Sdk",
            home / "AppData" / "Local" / "Android" / "Sdk",
        ]
    )
    suffixes = ("", ".exe") if os.name == "nt" else ("",)
    for root in roots:
        for suffix in suffixes:
            path = root / sdk_subdir / f"{configured}{suffix}"
            if path.is_file():
                return str(path.resolve())
    return ""


def run(args: list[str], env: dict[str, str], timeout: int = 30, detail_chars: int = 800) -> bytes:
    proc = subprocess.run(  # noqa: S603 -- argument list, no shell
        args,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if proc.returncode:
        detail = (proc.stderr or proc.stdout).decode(errors="replace").strip()[-detail_chars:]
        name = Path(args[0]).name
        raise ValueError(f"{name} exited {proc.returncode}: {detail or 'no output'}")
    return proc.stdout


def command(args: list[str], env: dict[str, str], timeout: int = 30) -> str:
    return run(args, env, timeout).decode(errors="replace").strip()


def list_avds(emulator_bin: str, env: dict[str, str]) -> list[str]:
    """List Android Virtual Devices known to the local Android SDK."""
    output = command([emulator_bin, "-list-avds"], env, timeout=30)
    return [line.strip() for line in output.splitlines() if line.strip()]


def allocate_emulator_port() -> int:
    """Find a free even console port (and adjacent ADB port + 1) on loopback."""
    ports = list(range(EMULATOR_PORT_MIN, EMULATOR_PORT_MAX, 2))
    offset = secrets.randbelow(len(ports))
    ordered = ports[offset:] + ports[:offset]
    for port in ordered:
        try:
            with (
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as console_sock,
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as adb_sock,
            ):
                console_sock.bind(("127.0.0.1", port))
                adb_sock.bind(("127.0.0.1", port + 1))
                return port
        except OSError:
            continue
    raise ValueError(
        f"No free Android Emulator console port pair available in {EMULATOR_PORT_MIN}-"
        f"{EMULATOR_PORT_MAX}; stop unused emulators and retry"
    )


def build_avd_command(
    emulator_bin: str,
    avd: str,
    port: int,
    *,
    headless: bool = True,
    gpu: str = "auto",
    memory_mb: int = 3072,
    cores: int = 2,
    snapshot: str | None = None,
) -> list[str]:
    """Build the headless read-only Android Emulator command line."""
    args = [
        emulator_bin,
        "-avd",
        avd,
        "-port",
        str(port),
        "-no-audio",
        "-no-boot-anim",
        "-no-snapshot-save",
        "-read-only",
    ]
    if headless:
        args.append("-no-window")
    if snapshot:
        args.extend(["-snapshot", snapshot])
    else:
        args.append("-no-snapshot-load")
    args.extend(
        [
            "-gpu",
            gpu,
            "-memory",
            str(memory_mb),
            "-cores",
            str(cores),
        ]
    )
    return args


def start_avd(
    emulator_bin: str,
    avd: str,
    log_path: Path,
    env: dict[str, str],
    *,
    headless: bool = True,
    gpu: str = "auto",
    memory_mb: int = 3072,
    cores: int = 2,
    snapshot: str | None = None,
) -> tuple[str, int, subprocess.Popen[bytes]]:
    """Launch a disposable read-only AVD instance; return ``(serial, port, proc)``."""
    available = list_avds(emulator_bin, env)
    if avd not in available:
        listed = ", ".join(available) if available else "(none configured)"
        raise ValueError(
            f"Android AVD {avd!r} not found. Available AVDs: {listed}. "
            "Create a google_apis userdebug AVD in Android Studio or with the Android CLI "
            "(`android emulator create` / `android sdk install`)."
        )
    port = allocate_emulator_port()
    argv = build_avd_command(
        emulator_bin,
        avd,
        port,
        headless=headless,
        gpu=gpu,
        memory_mb=memory_mb,
        cores=cores,
        snapshot=snapshot,
    )
    with log_path.open("ab") as log:
        proc = subprocess.Popen(  # noqa: S603 -- validated SDK binary and arguments
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
    return f"emulator-{port}", port, proc


def _log_excerpt(log_path: Path | None) -> str:
    if log_path is None or not log_path.is_file():
        return ""
    with contextlib.suppress(OSError):
        text = log_path.read_text(errors="replace").strip()
        if text:
            return f" (emulator.log: {text[-500:]})"
    return ""


def _try_adb_root(adb: list[str], env: dict[str, str]) -> bool:
    """Attempt ``adb root`` on userdebug/eng builds; return whether adbd runs as UID 0."""
    with contextlib.suppress(ValueError, subprocess.TimeoutExpired):
        command([*adb, "root"], env, timeout=20)
        command([*adb, "wait-for-device"], env, timeout=30)
    with contextlib.suppress(ValueError, subprocess.TimeoutExpired):
        uid = command([*adb, "shell", "id", "-u"], env, timeout=15).strip()
        return uid == "0"
    return False


def wait_for_boot(
    adb: list[str],
    env: dict[str, str],
    *,
    proc: subprocess.Popen[bytes] | None = None,
    log_path: Path | None = None,
    try_root: bool = True,
    timeout_s: int = BOOT_TIMEOUT_S,
) -> dict[str, Any]:
    """Wait until Android finishes booting and package manager is usable."""

    def call(*args: str, timeout: int = 30) -> str:
        return command([*adb, *args], env, timeout)

    deadline = time.monotonic() + timeout_s
    detail = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise ValueError(
                f"Android emulator exited during boot with code {proc.returncode}"
                f"{_log_excerpt(log_path)}"
            )
        try:
            if (
                call("get-state", timeout=10) == "device"
                and call("shell", "getprop", "sys.boot_completed", timeout=15) == "1"
                and "package:" in call("shell", "pm", "path", "android", timeout=15)
            ):
                break
        except (ValueError, subprocess.TimeoutExpired) as error:
            detail = f": {error}"
        time.sleep(1)
    else:
        raise ValueError(
            f"Timed out waiting for Android device to boot{detail}{_log_excerpt(log_path)}"
        )

    rooted = (
        _try_adb_root(adb, env)
        if try_root
        else (call("shell", "id", "-u", timeout=15).strip() == "0")
    )
    return {
        "fingerprint": call("shell", "getprop", "ro.build.fingerprint"),
        "abis": [
            abi.strip()
            for abi in call("shell", "getprop", "ro.product.cpu.abilist").split(",")
            if abi.strip()
        ],
        "sdk": call("shell", "getprop", "ro.build.version.sdk"),
        "rooted": rooted,
    }


def attach_existing_device(
    adb_bin: str,
    serial: str,
    env: dict[str, str],
    *,
    try_root: bool = True,
) -> dict[str, Any]:
    """Verify an already-running emulator or physical device is reachable over ADB."""
    if HOST_PORT_RE.fullmatch(serial):
        with contextlib.suppress(ValueError, subprocess.TimeoutExpired):
            command([adb_bin, "connect", serial], env, timeout=15)
    adb = [adb_bin, "-s", serial]
    state = command([*adb, "get-state"], env, timeout=15)
    if state != "device":
        raise ValueError(f"ADB device {serial!r} is not online (state={state!r})")
    return wait_for_boot(adb, env, try_root=try_root, timeout_s=30)


def install_flags(sdk: str) -> list[str]:
    """Android 14+ refuses old targetSdk APKs (common pentest targets) unless told otherwise."""
    return ["-r", "--bypass-low-target-sdk-block"] if sdk.isdigit() and int(sdk) >= 34 else ["-r"]
