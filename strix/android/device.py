"""A scan-owned Android Emulator (AVD) or attached ADB device for dynamic testing."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from strix.android import emulator, worker_flags
from strix.android.proxy import unwire_proxy, validate_proxy_port, wire_proxy
from strix.report.writer import atomic_write_text


class DeviceConfig(BaseModel):
    """Operator-owned Android device controls; never populated by model tool calls."""

    model_config = ConfigDict(extra="forbid")
    backend: Literal["avd", "adb"] = "avd"
    avd: str | None = None
    serial: str | None = None
    emulator: str = "emulator"
    adb: str = "adb"
    headless: bool = True
    gpu: str = "auto"
    snapshot: str | None = None
    cores: int = Field(default=2, ge=1, le=32)
    memory_mb: int = Field(default=3072, ge=1024, le=32768)
    root: bool = True
    state_dir: Path = Field(default_factory=lambda: Path.home() / ".strix/android")
    proxy_port: int | None = None
    proxy_ca_cert: Path | None = None

    @model_validator(mode="after")
    def validate_config(self) -> DeviceConfig:
        if self.serial is not None and self.avd is None:
            self.backend = "adb"
        if self.backend == "avd":
            if not self.avd:
                raise ValueError(
                    "Configure an Android AVD name (--avd / --android-avd) "
                    "or attach an existing device (--serial / --android-serial)"
                )
            self.avd = emulator.validate_avd_name(self.avd)
            self.gpu = emulator.validate_gpu(self.gpu)
            self.snapshot = emulator.validate_snapshot(self.snapshot)
        else:
            if not self.serial:
                raise ValueError("Configure an ADB serial when backend='adb'")
            self.serial = emulator.validate_serial(self.serial)
        self.state_dir = self.state_dir.expanduser().resolve()
        self.proxy_port = validate_proxy_port(self.proxy_port)
        if self.proxy_ca_cert is not None:
            self.proxy_ca_cert = self.proxy_ca_cert.expanduser().resolve()
        return self


class AndroidDevice:
    """Own one AVD instance (or attach to one existing ADB serial) for a scan."""

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self.run_id = "strix" + uuid4().hex[:16]
        self.directory = config.state_dir / "runs" / self.run_id
        self.serial: str | None = None
        self.metadata: dict[str, Any] = {
            "run_id": self.run_id,
            "backend": config.backend,
            "status": "not_started",
        }
        self.env = dict(os.environ)
        self._attempted = False
        self._proxy_wired = False
        self._adb = ""
        self._emulator_proc: subprocess.Popen[bytes] | None = None
        self._reaper: subprocess.Popen[bytes] | None = None
        self._lifetime_fd: int | None = None

    def _record(self) -> None:
        atomic_write_text(self.directory / "device.json", json.dumps(self.metadata, indent=2))

    def _start_reaper(self) -> None:
        python_flags = worker_flags()
        env = self.env.copy()
        if not python_flags:
            # The reaper can outlive the one-file bundle's temporary directory.
            env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        read_fd, write_fd = os.pipe()
        try:
            with (self.directory / "cleanup.log").open("ab") as log:
                self._reaper = subprocess.Popen(  # noqa: S603 -- fixed module and owned state
                    [
                        sys.executable,
                        *python_flags,
                        "strix.android.reaper",
                        str(self.directory / "device.json"),
                    ],
                    env=env,
                    # The lifetime pipe is the reaper's stdin: pass_fds is POSIX-only.
                    stdin=read_fd,
                    start_new_session=True,
                    creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            self._lifetime_fd = write_fd
        except BaseException:
            os.close(write_fd)
            raise
        finally:
            os.close(read_fd)

    def start(self) -> dict[str, Any]:
        if self.metadata["status"] == "ready":
            return self.metadata
        if self.metadata["status"] != "not_started":
            raise ValueError("Device session cannot be restarted; start a fresh scan")
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.metadata.update(status="starting", backend=self.config.backend)
        try:
            self._adb = emulator.find_sdk_tool(
                self.config.adb, sdk_subdir="platform-tools", env=self.env
            )
            if not self._adb:
                raise ValueError(  # noqa: TRY301
                    "Install Android platform-tools; adb is missing"
                )
            if self.config.backend == "adb":
                self._start_adb()
            else:
                self._start_avd()
            if self.config.proxy_port is not None:
                proxy = wire_proxy(self, self.config.proxy_port, self.config.proxy_ca_cert)
                self._proxy_wired = proxy["enabled"]
                self.metadata["proxy"] = proxy
            self.metadata["status"] = "ready"
            self._record()
        except BaseException as error:
            self.metadata.update(status="failed", error=str(error))
            self._record()
            self.close()
            raise
        return self.metadata

    def _start_adb(self) -> None:
        serial = str(self.config.serial)
        self.serial = serial
        self.metadata.update(serial=serial, owned=False)
        self._record()
        self._attempted = True
        info = emulator.attach_existing_device(
            self._adb, serial, self.env, try_root=self.config.root
        )
        self.metadata.update(info)

    def _start_avd(self) -> None:
        emulator_bin = emulator.find_sdk_tool(
            self.config.emulator, sdk_subdir="emulator", env=self.env
        )
        if not emulator_bin:
            raise ValueError(
                "Install the Android SDK Emulator; 'emulator' binary is missing "
                "(check PATH or ANDROID_HOME)"
            )
        avd = str(self.config.avd)
        log_path = self.directory / "emulator.log"
        self.metadata.update(avd=avd, owned=True, emulator_log=str(log_path))
        serial, port, proc = emulator.start_avd(
            emulator_bin,
            avd,
            log_path,
            self.env,
            headless=self.config.headless,
            gpu=self.config.gpu,
            memory_mb=self.config.memory_mb,
            cores=self.config.cores,
            snapshot=self.config.snapshot,
        )
        self.serial = serial
        self._emulator_proc = proc
        self.metadata.update(
            serial=serial,
            console_port=port,
            emulator_pid=proc.pid,
        )
        self._record()
        self._start_reaper()
        self._attempted = True
        info = emulator.wait_for_boot(
            [self._adb, "-s", serial],
            self.env,
            proc=proc,
            log_path=log_path,
            try_root=self.config.root,
        )
        self.metadata.update(info)

    def _adb_raw(self, *args: str, timeout: int = 30) -> bytes:
        # The model never chooses an ADB server or serial and cannot run host shell commands.
        return emulator.run([self._adb, "-s", str(self.serial), *args], self.env, timeout, 4000)

    def adb(self, *args: str, timeout: int = 30) -> bytes:
        self.start()
        return self._adb_raw(*args, timeout=timeout)

    def close(self) -> None:
        if not self._attempted:
            return
        if self._proxy_wired and self.config.proxy_port is not None:
            unwire_proxy(self, self.config.proxy_port)
            self._proxy_wired = False
        if self.config.backend == "adb":
            self.metadata.update(status="closed", cleanup="detached")
            self._record()
            self._attempted = False
            return
        if self._lifetime_fd is not None:
            os.close(self._lifetime_fd)
            self._lifetime_fd = None
        if self._reaper is not None:
            self._reaper.wait(timeout=130)
        if self._emulator_proc is not None:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                self._emulator_proc.wait(timeout=5)
            self._emulator_proc = None
        self.metadata = json.loads((self.directory / "device.json").read_text())
        self._attempted = False
        if self.metadata.get("cleanup") != "removed":
            raise ValueError(f"Android cleanup unconfirmed: {self.metadata}")
