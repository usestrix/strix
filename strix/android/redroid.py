"""Boot one disposable redroid container and wait until Android is usable."""

from __future__ import annotations

import re
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


DEFAULT_IMAGE = "redroid/redroid:15.0.0_64only-latest"
KATA_RUNTIME = "io.containerd.kata.v2"
# Docker on macOS and Windows already runs every container inside its own Linux VM, so the
# daemon's default runtime ("") is the isolation boundary there; Linux needs a microVM runtime.
DOCKER_VM_HOST = sys.platform in {"darwin", "win32"}
DEFAULT_RUNTIME = "" if DOCKER_VM_HOST else KATA_RUNTIME
# Host-kernel or non-microVM OCI runtimes that must not run redroid's root/SYS_ADMIN init.
HOST_KERNEL_RUNTIMES = frozenset(
    {
        "runc",
        "crun",
        "youki",
        "nvidia",
        "sysbox-runc",
        "runsc",
        "io.containerd.runc.v1",
        "io.containerd.runc.v2",
        "io.containerd.runsc.v1",
    }
)
RUNTIME_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
BOOTSTRAP_LINKER = "/system/bin/bootstrap/linker64"
# Kata rejects --privileged (it replays every host device node into the guest), so a microVM
# device gets capabilities only and builds its own /dev from the guest kernel before Android's init.
# /data is guest tmpfs: virtiofs-shared volumes lack the POSIX ACLs vold needs for user storage.
GUEST_INIT = (
    f'T="{BOOTSTRAP_LINKER} /system/bin/toybox"; '
    "$T mount -o remount,rw /sys && $T mount -o remount,rw /sys/fs/cgroup && "
    "$T mount -t devtmpfs devtmpfs /dev && $T mkdir -p /dev/binderfs && "
    "$T mount -t binder binder /dev/binderfs || exit 1; "
    "for b in binder hwbinder vndbinder; do "
    "$T chmod 0666 /dev/binderfs/$b && $T ln -s /dev/binderfs/$b /dev/$b || exit 1; done; "
    'unset LD_LIBRARY_PATH; exec /init qemu=1 androidboot.hardware=redroid "$@"'
)
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
BOOT_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE | re.MULTILINE,
)


def validate_runtime(runtime: str) -> str:
    """Require a microVM OCI runtime on Linux; "" selects the Docker VM's default elsewhere."""
    cleaned = runtime.strip()
    if DOCKER_VM_HOST and not cleaned:
        return ""
    if not cleaned or not RUNTIME_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"Configure a valid microVM OCI runtime name (for example {KATA_RUNTIME})")
    lowered = cleaned.lower()
    host_kernel = lowered in HOST_KERNEL_RUNTIMES or ".runc." in lowered or ".runsc." in lowered
    if host_kernel and not DOCKER_VM_HOST:
        raise ValueError(
            f"Runtime {cleaned!r} does not isolate redroid in a microVM; "
            f"use a microVM runtime such as Kata Containers ({KATA_RUNTIME})"
        )
    return cleaned


def is_microvm(runtime: str) -> bool:
    lowered = runtime.lower()
    return bool(lowered) and not (
        lowered in HOST_KERNEL_RUNTIMES or ".runc." in lowered or ".runsc." in lowered
    )


def host_boot_id() -> str | None:
    """Read the Linux host kernel boot_id when available, or None on non-Linux hosts."""
    try:
        raw = BOOT_ID_PATH.read_text().strip()
    except OSError:
        return None
    match = BOOT_ID_RE.fullmatch(raw)
    return match[0].lower() if match else None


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
            # Android's init exits at once when the microVM guest kernel lacks binder.
            raise ValueError(
                "redroid container exited during boot; check that the microVM guest kernel "
                "provides Android binder and loop support"
            )
        time.sleep(1)
    raise ValueError(f"Timed out connecting to redroid at {serial}: {detail}")


def probe_guest_kernel(docker: str, image: str, runtime: str, env: dict[str, str]) -> None:
    """Verify the runtime boots an isolated guest kernel with Android binder support."""
    runtime = validate_runtime(runtime)
    # The image's bootstrap linker runs toybox before /apex exists, so the microVM's guest
    # kernel is inspected without a helper image.
    listing = command(
        [
            docker,
            "run",
            "--rm",
            *([f"--runtime={runtime}"] if runtime else []),
            "--pull=never",
            "--network=none",
            f"--entrypoint={BOOTSTRAP_LINKER}",
            "--env=LD_LIBRARY_PATH=/system/lib64/bootstrap",
            "--",
            image,
            "/system/bin/toybox",
            "cat",
            "/proc/devices",
            "/proc/sys/kernel/random/boot_id",
        ],
        env,
        120,
    )
    host_id = host_boot_id()
    if host_id is not None:
        guest_match = BOOT_ID_RE.search(listing)
        if not guest_match or guest_match[0].lower() == host_id:
            raise ValueError(
                f"Runtime {runtime!r} shares the host kernel; configure a microVM runtime "
                f"such as Kata Containers ({KATA_RUNTIME})"
            )
    if not re.search(r"^\s*\d+ binder$", listing, re.MULTILINE):
        where = f"The {runtime!r} guest kernel" if runtime else "The Docker VM kernel"
        raise ValueError(
            f"{where} does not provide Android binder; configure a binder-enabled kernel "
            "(Kata guest kernel on Linux, the Docker VM kernel on macOS and Windows)"
        )


def start_device(
    docker: str,
    adb: str,
    name: str,
    image: str,
    env: dict[str, str],
    record: dict[str, Any],
    options: Sequence[str] = (),
    runtime: str = DEFAULT_RUNTIME,
) -> str:
    """Boot one uniquely named redroid microVM container; return its loopback-only ADB serial."""
    runtime = validate_runtime(runtime)
    probe_guest_kernel(docker, image, runtime, env)
    boot = ["androidboot.use_memfd=1", "androidboot.redroid_gpu_mode=guest"]
    if is_microvm(runtime):
        isolation = [
            f"--runtime={runtime}",
            "--cap-add=ALL",
            "--tmpfs=/data:rw,exec,suid,dev",
            f"--entrypoint={BOOTSTRAP_LINKER}",
            "--env=LD_LIBRARY_PATH=/system/lib64/bootstrap",
        ]
        boot = ["/system/bin/sh", "-c", GUEST_INIT, "init", *boot]
    else:
        # Docker's own VM (macOS, Windows) is the boundary; its runc boots redroid directly.
        isolation = [
            *([f"--runtime={runtime}"] if runtime else []),
            "--privileged",
            "--volume=/data",
        ]
    command(
        [
            docker,
            "create",
            "--name",
            name,
            *isolation,
            "--pull=never",
            "--publish",
            "127.0.0.1::5555",
            *options,
            "--",
            image,
            *boot,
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


def install_flags(sdk: str) -> list[str]:
    """Android 14+ refuses old targetSdk APKs (common pentest targets) unless told otherwise."""
    return ["-r", "--bypass-low-target-sdk-block"] if sdk.isdigit() and int(sdk) >= 34 else ["-r"]


def wait_for_boot(adb: list[str], env: dict[str, str]) -> dict[str, Any]:
    """Wait for Android services, not just an ADB transport, and record the image."""

    def call(*args: str, timeout: int = 30) -> str:
        return command([*adb, *args], env, timeout)

    call("wait-for-device", timeout=90)
    deadline = time.monotonic() + 90
    detail = ""
    while time.monotonic() < deadline:
        # Docker's port proxy can accept ADB before adbd is up, which drops early commands
        # ("error: closed"); keep polling until the deadline instead of failing the boot.
        try:
            if call("shell", "getprop", "sys.boot_completed") == "1" and "package:" in call(
                "shell", "pm", "path", "android"
            ):
                break
        except (ValueError, subprocess.TimeoutExpired) as error:
            detail = f": {error}"
        time.sleep(1)
    else:
        raise ValueError(f"Timed out waiting for Android package manager{detail}")
    return {
        "fingerprint": call("shell", "getprop", "ro.build.fingerprint"),
        "abis": call("shell", "getprop", "ro.product.cpu.abilist").split(","),
        "sdk": call("shell", "getprop", "ro.build.version.sdk"),
    }
