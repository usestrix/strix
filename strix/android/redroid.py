"""Boot one disposable redroid container and wait until Android is usable."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


DEFAULT_IMAGE = "redroid/redroid:16.0.0-latest"
# Android's init and the services it starts keep these; a missing one stops the boot.
# SYS_ADMIN is irreducible: init mounts /apex, binderfs and cgroups and labels its files.
CAPABILITIES = (
    "BLOCK_SUSPEND",
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "IPC_LOCK",
    "KILL",
    "MKNOD",
    "NET_ADMIN",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_ADMIN",
    "SYS_CHROOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "WAKE_ALARM",
)
LOOP_BLOCK = "/sys/devices/virtual/block"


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


def device_access(docker: str, image: str, env: dict[str, str]) -> list[str]:
    """Grant only the host devices Android needs: binder, loop devices for APEX, kernel log."""
    # The image's bootstrap linker runs toybox before /apex exists, so the daemon's kernel
    # is read without a helper image. Binder's major number is assigned per host.
    listing = command(
        [
            docker,
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--entrypoint=/system/bin/bootstrap/linker64",
            "--env=LD_LIBRARY_PATH=/system/lib64/bootstrap",
            "--",
            image,
            "/system/bin/toybox",
            "grep",
            "-hwE",
            "binder|loop[0-9]+",
            "/proc/devices",
            "/proc/diskstats",
        ],
        env,
        120,
    )
    binder = re.search(r"^\s*(\d+) binder$", listing, re.MULTILINE)
    if not binder:
        raise ValueError("The Docker daemon's kernel does not provide Android binder")
    loops = re.findall(r"^\s*7\s+\d+ (loop\d+) ", listing, re.MULTILINE)
    return [
        f"--device-cgroup-rule=c {binder[1]}:* rwm",
        # Idle loop devices are passed in; init creates nodes for any it has to add.
        "--device-cgroup-rule=b 7:* rwm",
        "--device=/dev/kmsg",
        "--device=/dev/loop-control",
        *(f"--device=/dev/{loop}" for loop in loops),
    ]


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
    access = device_access(docker, image, env)
    command(
        [
            docker,
            "create",
            "--name",
            name,
            "--cap-drop=ALL",
            *(f"--cap-add={capability}" for capability in CAPABILITIES),
            # Docker's default AppArmor profile denies every mount; seccomp stays on.
            "--security-opt=apparmor=unconfined",
            # Android mounts its own cgroup tree, scoped to this container.
            "--cgroupns=private",
            "--tmpfs=/sys/fs/cgroup",
            f"--volume={LOOP_BLOCK}:{LOOP_BLOCK}",
            *access,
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
