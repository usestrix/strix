"""A scan-owned Cuttlefish device, kept alive for iterative agent testing."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import IO, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from strix.android.worker import command, instance_serial, wait_for_boot
from strix.report.writer import atomic_write_text


class DeviceConfig(BaseModel):
    """Operator-owned paths and resource controls; never populated by model tool calls."""

    model_config = ConfigDict(extra="forbid")
    backend: Literal["native", "podcvd"] = "native"
    host_out: Path
    product_out: Path
    qemu_binary_dir: Path | None = None
    adb: str = "adb"
    instance_num: int = Field(default=10, ge=1, le=100)
    cpus: int = Field(default=2, ge=1, le=32)
    memory_mb: int = Field(default=3072, ge=1024, le=32768)
    state_dir: Path = Field(default_factory=lambda: Path.home() / ".strix/android")

    @model_validator(mode="after")
    def validate_paths(self) -> DeviceConfig:
        for name in ("host_out", "product_out", "state_dir", "qemu_binary_dir"):
            value = getattr(self, name)
            if value is not None:
                setattr(self, name, value.expanduser().resolve())
        if self.backend == "native" and self.qemu_binary_dir is None:
            raise ValueError("Native Cuttlefish requires qemu_binary_dir")
        return self


class AndroidDevice:
    """Own exactly one device. Failed cleanup retains state and is reported as an error."""

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self.run_id = "strix" + uuid4().hex[:16]
        self.directory = config.state_dir / "runs" / self.run_id
        self.serial: str | None = None
        self.metadata: dict[str, Any] = {"run_id": self.run_id, "status": "not_started"}
        self.env = dict(os.environ)
        self._lock: IO[str] | None = None
        self._stop: list[str] | None = None
        self._attempted = False
        self._adb = ""
        self._reaper: subprocess.Popen[bytes] | None = None
        self._lifetime_fd: int | None = None

    def _record(self) -> None:
        atomic_write_text(self.directory / "device.json", json.dumps(self.metadata, indent=2))

    def _start_reaper(self) -> None:
        read_fd, write_fd = os.pipe()
        inherited = [read_fd]
        if self._lock is not None:
            inherited.append(self._lock.fileno())
        try:
            with (self.directory / "cleanup.log").open("ab") as log:
                self._reaper = subprocess.Popen(  # noqa: S603 -- fixed module and owned state
                    [
                        sys.executable,
                        "-m",
                        "strix.android.reaper",
                        str(read_fd),
                        str(self.directory / "device.json"),
                    ],
                    env=self.env,
                    pass_fds=tuple(inherited),
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            self._lifetime_fd = write_fd
        except BaseException:
            os.close(write_fd)
            raise
        finally:
            os.close(read_fd)

    def _native_commands(self) -> list[str]:
        config = self.config
        launch = config.host_out / "bin/launch_cvd"
        stop = config.host_out / "bin/stop_cvd"
        qemu = config.qemu_binary_dir
        if not launch.is_file() or not stop.is_file() or qemu is None:
            raise ValueError("Native host package needs bin/launch_cvd and bin/stop_cvd")
        if not (qemu / "qemu-system-aarch64").is_file():
            raise ValueError("qemu_binary_dir must contain Meta's qemu-system-aarch64")
        locks = config.state_dir / "locks"
        locks.mkdir(parents=True, exist_ok=True)
        # This lock covers the complete lifetime, including cleanup, across Strix processes.
        self._lock = (locks / f"native-{config.instance_num}.lock").open("a+")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(f"Android instance {config.instance_num} is already in use") from None
        port = 6520 + config.instance_num - 1
        with socket.socket() as probe:
            # A completed scan can leave TIME_WAIT connections on the ADB port.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
        home = self.directory / "home"
        home.mkdir()
        temporary = self.directory / "tmp"
        temporary.mkdir()
        self.env.update(
            HOME=str(home),
            TMPDIR=str(temporary),
            CUTTLEFISH_INSTANCE=str(config.instance_num),
        )
        # Isolate the global config symlink and writable overlays from all other devices.
        self.env.pop("CUTTLEFISH_CONFIG_FILE", None)
        self.serial = f"127.0.0.1:{port}"
        self._stop = [str(stop), f"--instance_num={config.instance_num}"]
        return [
            str(launch),
            "--daemon",
            "--num_instances=1",
            f"--instance_nums={config.instance_num}",
            f"--system_image_dir={config.product_out}",
            f"--qemu_binary_dir={qemu}",
            "--vm_manager=qemu_cli",
            "--vhost_user_vsock=true",
            "--device_external_network=slirp",
            "--enable_tap_devices=false",
            "--gpu_mode=guest_swiftshader",
            "--start_webrtc=false",
            "--resume=false",
            "--report_anonymous_usage_stats=n",
            f"--cpus={config.cpus}",
            f"--memory_mb={config.memory_mb}",
        ]

    def start(self) -> dict[str, Any]:
        if self.metadata["status"] == "ready":
            return self.metadata
        if self.metadata["status"] != "not_started":
            raise ValueError("Device session cannot be restarted; start a fresh scan")
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.metadata.update(status="starting", backend=self.config.backend)
        try:
            self._adb = shutil.which(self.config.adb) or ""
            if not self._adb:
                raise ValueError("Install Android platform-tools; adb is missing")  # noqa: TRY301
            for path in (self.config.host_out, self.config.product_out):
                if not path.is_dir():
                    raise ValueError(f"Android build directory is missing: {path}")  # noqa: TRY301
            self.env.update(
                ANDROID_HOST_OUT=str(self.config.host_out),
                ANDROID_PRODUCT_OUT=str(self.config.product_out),
                PATH=str(self.config.host_out / "bin") + os.pathsep + self.env.get("PATH", ""),
            )
            if self.config.backend == "native":
                launch = self._native_commands()
            else:
                podcvd = shutil.which("podcvd")
                if not podcvd or not Path("/dev/kvm").exists():
                    raise ValueError("podcvd needs Linux KVM and podcvd on PATH")  # noqa: TRY301
                self.env["PODCVD_CLIENT_ID"] = self.run_id
                selector = [podcvd, f"--group_name={self.run_id}"]
                launch = [
                    *selector,
                    "create",
                    f"--base_directory={self.directory / 'device-state'}",
                    "--report_anonymous_usage_stats=n",
                ]
                self._stop = [*selector, "remove"]
            # Persist ownership before launch, so an interrupted start can be diagnosed.
            self.metadata["cleanup_command"] = self._stop
            self.metadata["home"] = self.env.get("HOME")
            self._record()
            self._start_reaper()
            self._attempted = True
            raw = command(launch, self.env, 600)
            if self.config.backend == "podcvd":
                self.serial = instance_serial(raw, self.run_id)
            self.metadata["serial"] = self.serial
            command([self._adb, "connect", str(self.serial)], self.env)
            self.metadata.update(wait_for_boot([self._adb, "-s", str(self.serial)], self.env))
            self.metadata["status"] = "ready"
            self._record()
        except BaseException as error:
            self.metadata.update(status="failed", error=str(error))
            self._record()
            self.close()
            raise
        return self.metadata

    def adb(self, *args: str, timeout: int = 30) -> bytes:
        self.start()
        # The model never chooses an ADB server or serial and cannot run host shell commands.
        result = subprocess.run(  # noqa: S603
            [self._adb, "-s", str(self.serial), *args],
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode:
            detail = (result.stderr or result.stdout).decode(errors="replace").strip()[-4000:]
            raise ValueError(f"ADB exited {result.returncode}: {detail or 'no output'}")
        return result.stdout

    def close(self) -> None:
        try:
            if self._attempted and self._stop:
                if self._lifetime_fd is not None:
                    os.close(self._lifetime_fd)
                    self._lifetime_fd = None
                if self._reaper is not None:
                    self._reaper.wait(timeout=130)
                self.metadata = json.loads((self.directory / "device.json").read_text())
                self._attempted = False
                if self.metadata.get("cleanup") != "removed":
                    raise ValueError(f"Android cleanup unconfirmed: {self.metadata}")
        finally:
            if self._lock:
                self._lock.close()
                self._lock = None
