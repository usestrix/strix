"""The default sandbox image is built here and never downloaded or published."""

from __future__ import annotations

import hashlib
import io
import re
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from strix.interface import environment
from strix.runtime import sandbox_image
from strix.runtime.sandbox_image import DEFAULT_IMAGE, SandboxImageError
from tests.test_sandbox_image_tag import _Docker, _prepare


ROOT = Path(__file__).parents[1]
TAG = DEFAULT_IMAGE.rpartition(":")[2]
FORMER = [
    f"ghcr.io/jakobkretz/strix-sandbox:{TAG}",
    *(f"ghcr.io/jakobkretz/amberowl-sandbox@{d}" for d in sandbox_image._FORMER_DIGESTS.values()),
]


def test_a_missing_default_image_is_built_and_not_pulled(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()
    monkeypatch.setattr(environment, "build_sandbox_image", docker.present.add)

    _prepare(monkeypatch, docker, DEFAULT_IMAGE)

    assert DEFAULT_IMAGE in docker.present
    assert docker.pulled == []


@pytest.mark.parametrize("former", FORMER)
def test_the_image_of_an_earlier_version_is_used_again(
    monkeypatch: pytest.MonkeyPatch, former: str
) -> None:
    docker = _Docker(former)
    monkeypatch.setattr(environment, "build_sandbox_image", lambda _image: pytest.fail("built"))

    _prepare(monkeypatch, docker, DEFAULT_IMAGE)

    assert DEFAULT_IMAGE in docker.present


def test_an_image_of_another_version_is_not_used() -> None:
    docker = _Docker("ghcr.io/jakobkretz/amberowl-sandbox:0.0.1-fork.1")

    assert sandbox_image.find_former_image(docker, DEFAULT_IMAGE) is None


def _fails(_image: str) -> None:
    raise SandboxImageError("exit code 1")


@pytest.mark.parametrize("build", [_fails, lambda _image: None])
def test_a_scan_does_not_start_without_the_image(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], build: Any
) -> None:
    monkeypatch.setattr(environment, "build_sandbox_image", build)
    monkeypatch.setattr(environment, "report_error", lambda *_args: None)

    with pytest.raises(SystemExit):
        _prepare(monkeypatch, _Docker(), DEFAULT_IMAGE)

    assert "FAILED TO BUILD IMAGE" in capsys.readouterr().out


def test_the_build_gets_every_file_the_dockerfile_copies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dockerfile = (ROOT / "containers/Dockerfile.fork").read_text(encoding="utf-8")
    copies = re.findall(r"^COPY (?:--\S+ )*(.+) \S+$", dockerfile, re.MULTILINE)
    needed = {name for line in copies for name in line.split()}
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def run(command: list[str], **kwargs: Any) -> Any:
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setenv("DOCKER_CONTEXT", "elsewhere")
    monkeypatch.setattr(sandbox_image.shutil, "which", lambda _name: "/bin/docker")
    monkeypatch.setattr(subprocess, "run", run)

    sandbox_image.build_sandbox_image(DEFAULT_IMAGE)

    [(command, kwargs)] = calls
    assert DEFAULT_IMAGE in command
    assert kwargs["env"]["DOCKER_BUILDKIT"] == "1"
    assert "DOCKER_CONTEXT" not in kwargs["env"]
    with tarfile.open(fileobj=io.BytesIO(kwargs["input"])) as archive:
        modes = {entry.name: entry.mode for entry in archive}
    assert needed
    assert needed <= modes.keys()
    assert command[command.index("-f") + 1] in modes
    assert modes["containers/fork-check.sh"] == 0o755


def test_a_failed_build_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox_image.shutil, "which", lambda _name: "/bin/docker")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: SimpleNamespace(returncode=1))

    with pytest.raises(SandboxImageError, match="exit code 1"):
        sandbox_image.build_sandbox_image(DEFAULT_IMAGE)


def test_windows_line_endings_do_not_reach_the_image(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    package = tmp_path / "strix"
    for name in ("containers/Dockerfile.fork", "containers/a.sh", *sandbox_image.SHARED_MODULES):
        (package / name).parent.mkdir(parents=True, exist_ok=True)
        (package / name).write_bytes(b"one\r\ntwo\r\n")
    monkeypatch.setattr(sandbox_image, "_PACKAGE", package)

    assert set(sandbox_image.build_files().values()) == {b"one\ntwo\n"}


def test_a_changed_image_gets_a_new_tag() -> None:
    """An image that has the name is not built again, so a change needs a new name.

    When this fails: raise the tag in strix/config/settings.py and enter both here.
    """
    files = sandbox_image.build_files()
    dockerfile = files["containers/Dockerfile.fork"].decode()
    copies = re.findall(r"^COPY (?:--\S+ )*(.+) \S+$", dockerfile, re.MULTILINE)
    used = {"containers/Dockerfile.fork", *(name for line in copies for name in line.split())}
    digest = hashlib.sha256()
    for name in sorted(used):
        digest.update(name.encode() + b"\0" + files[name] + b"\0")

    assert (TAG, digest.hexdigest()[:16]) == ("1.4.2-fork.3", "b34f31879d740a3e")


def test_no_workflow_publishes_an_image() -> None:
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        text = workflow.read_text(encoding="utf-8")
        assert "packages: write" not in text, workflow.name
        assert "docker push" not in text, workflow.name
