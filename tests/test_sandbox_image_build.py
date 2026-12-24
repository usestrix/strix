"""The default sandbox image is built here and never downloaded or published."""

from __future__ import annotations

import fnmatch
import hashlib
import io
import re
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface import environment
from strix.runtime import sandbox_image
from strix.runtime.sandbox_image import DEFAULT_IMAGE, SandboxImageError
from tests.test_sandbox_image_tag import _Docker, _prepare


if TYPE_CHECKING:
    from collections.abc import Iterable


ROOT = Path(__file__).parents[1]
TAG = DEFAULT_IMAGE.rpartition(":")[2]


def test_a_missing_default_image_is_built_and_not_pulled(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()
    monkeypatch.setattr(environment, "build_sandbox_image", docker.present.add)

    _prepare(monkeypatch, docker, DEFAULT_IMAGE)

    assert DEFAULT_IMAGE in docker.present
    assert docker.pulled == []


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


def _copied(files: Iterable[str]) -> set[str]:
    """Those of ``files`` that Dockerfile.fork copies from the build context."""
    dockerfile = (ROOT / "containers/Dockerfile.fork").read_text(encoding="utf-8")
    copies = re.findall(r"^COPY ((?:--\S+ )*)(.+) \S+$", dockerfile, re.MULTILINE)
    patterns = [name for flags, line in copies if "--from" not in flags for name in line.split()]
    assert patterns
    found = {pattern: fnmatch.filter(files, pattern) for pattern in patterns}
    assert [pattern for pattern, names in found.items() if not names] == []
    return {name for names in found.values() for name in names}


def test_the_build_gets_every_file_the_dockerfile_copies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    assert _copied(modes) <= modes.keys()
    # Go code that is missing would only be noticed by a user's first scan.
    proxy = {path.name for path in (ROOT / "containers/proxy").iterdir() if path.suffix != ".md"}
    sent = {Path(name).name for name in modes if name.startswith("containers/proxy/")}
    assert sent == {name for name in proxy if not name.endswith("_test.go")}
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
    proxy = ("containers/proxy/go.mod", "containers/proxy/go.sum", "containers/proxy/main.go")
    scripts = ("containers/Dockerfile.fork", "containers/a.sh")
    for name in (*scripts, *proxy, *sandbox_image.SHARED_MODULES):
        (package / name).parent.mkdir(parents=True, exist_ok=True)
        (package / name).write_bytes(b"one\r\ntwo\r\n")
    monkeypatch.setattr(sandbox_image, "_PACKAGE", package)

    assert set(sandbox_image.build_files().values()) == {b"one\ntwo\n"}


def test_a_changed_image_gets_a_new_tag() -> None:
    """An image that has the name is not built again, so a change needs a new name.

    When this fails: raise the tag in strix/config/settings.py and enter both here.
    """
    files = sandbox_image.build_files()
    used = {"containers/Dockerfile.fork", *_copied(files)}
    digest = hashlib.sha256()
    for name in sorted(used):
        digest.update(name.encode() + b"\0" + files[name] + b"\0")

    assert (TAG, digest.hexdigest()[:16]) == ("1.4.2-fork.9", "7ca641426d80d69e")


def test_the_own_base_leaves_out_the_rules_that_belong_to_the_templates() -> None:
    """An older list would let nuclei use rules that can stop a server."""
    commits = {
        re.findall(
            r"^ARG NUCLEI_TEMPLATES_COMMIT=(\w+)$",
            (ROOT / "containers" / name).read_text(encoding="utf-8"),
            re.MULTILINE,
        )[0]
        for name in ("Dockerfile.base", "Dockerfile.fork")
    }
    assert len(commits) == 1


def test_no_workflow_publishes_an_image() -> None:
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        text = workflow.read_text(encoding="utf-8")
        assert "packages: write" not in text, workflow.name
        assert "docker push" not in text, workflow.name
