"""A scan-owned redroid device, kept alive for iterative agent testing."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from strix.android import redroid
from strix.android.proxy import validate_upstream_proxy
from strix.report.writer import atomic_write_text


class DeviceConfig(BaseModel):
    """Operator-owned image and resource controls; never populated by model tool calls."""

    model_config = ConfigDict(extra="forbid")
    image: str = redroid.DEFAULT_IMAGE
    runtime: str = redroid.DEFAULT_RUNTIME
    docker: str = "docker"
    adb: str = "adb"
    cpus: int = Field(default=2, ge=1, le=32)
    memory_mb: int = Field(default=3072, ge=1024, le=32768)
    state_dir: Path = Field(default_factory=lambda: Path.home() / ".strix/android")
    frida_server: Path | None = None
    upstream_proxy: str | None = None

    @model_validator(mode="after")
    def validate_paths(self) -> DeviceConfig:
        self.runtime = redroid.validate_runtime(self.runtime)
        self.state_dir = self.state_dir.expanduser().resolve()
        if self.frida_server is not None:
            self.frida_server = self.frida_server.expanduser().resolve()
        self.upstream_proxy = validate_upstream_proxy(self.upstream_proxy)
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
        self._stop: list[str] | None = None
        self._attempted = False
        self._adb = ""
        self._reaper: subprocess.Popen[bytes] | None = None
        self._lifetime_fd: int | None = None

    def _record(self) -> None:
        atomic_write_text(self.directory / "device.json", json.dumps(self.metadata, indent=2))

    def _start_reaper(self) -> None:
        read_fd, write_fd = os.pipe()
        try:
            with (self.directory / "cleanup.log").open("ab") as log:
                self._reaper = subprocess.Popen(  # noqa: S603 -- fixed module and owned state
                    [
                        sys.executable,
                        "-P",
                        "-m",
                        "strix.android.reaper",
                        str(self.directory / "device.json"),
                    ],
                    env=self.env,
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
        self.metadata.update(
            status="starting", image=self.config.image, runtime=self.config.runtime
        )
        try:
            self._adb = shutil.which(self.config.adb) or ""
            docker = shutil.which(self.config.docker)
            if not self._adb:
                raise ValueError("Install Android platform-tools; adb is missing")  # noqa: TRY301
            if not docker:
                raise ValueError("Install Docker; docker is missing")  # noqa: TRY301
            # The container name is unique to this session, so cleanup cannot reach another
            # scan's device. Persist ownership before launch to diagnose an interrupted start.
            self._stop = [docker, "rm", "--force", "--volumes", self.run_id]
            self.metadata["cleanup_command"] = self._stop
            self._record()
            self._start_reaper()
            self._attempted = True
            self.serial = redroid.start_device(
                docker,
                self._adb,
                self.run_id,
                self.config.image,
                self.env,
                self.metadata,
                [f"--cpus={self.config.cpus}", f"--memory={self.config.memory_mb}m"],
                runtime=self.config.runtime,
            )
            self.metadata.update(redroid.wait_for_boot([self._adb, "-s", self.serial], self.env))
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
        return redroid.run([self._adb, "-s", str(self.serial), *args], self.env, timeout, 4000)

    def close(self) -> None:
        if not self._attempted or not self._stop:
            return
        if serial := self.metadata.get("serial"):
            # Best effort: the ADB server drops the transport anyway once the container is gone.
            with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
                redroid.command([self._adb, "disconnect", serial], self.env)
        if self._lifetime_fd is not None:
            os.close(self._lifetime_fd)
            self._lifetime_fd = None
        if self._reaper is not None:
            self._reaper.wait(timeout=130)
        self.metadata = json.loads((self.directory / "device.json").read_text())
        self._attempted = False
        if self.metadata.get("cleanup") != "removed":
            raise ValueError(f"Android cleanup unconfirmed: {self.metadata}")
