# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""``STRIX_DOCKER_SANDBOX_DEVICES`` passes host devices through to the sandbox container."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from strix.config.settings import RuntimeSettings
from strix.runtime import docker_client


if TYPE_CHECKING:
    import pytest


def test_unset_adds_no_devices(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(docker_client._SANDBOX_DEVICES_ENV, raising=False)
    kwargs: dict[str, object] = {}
    docker_client._apply_sandbox_devices(kwargs)
    assert kwargs == {}


def test_devices_are_mapped_to_the_same_path_rwm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(docker_client._SANDBOX_DEVICES_ENV, " /dev/net/tun, /dev/kvm ,,")
    kwargs: dict[str, object] = {}
    docker_client._apply_sandbox_devices(kwargs)
    assert kwargs["devices"] == ["/dev/net/tun:/dev/net/tun:rwm", "/dev/kvm:/dev/kvm:rwm"]


def test_existing_devices_are_kept_and_not_duplicated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(docker_client._SANDBOX_DEVICES_ENV, "/dev/fuse,/dev/net/tun")
    kwargs: dict[str, object] = {"devices": ["/dev/fuse"]}
    docker_client._apply_sandbox_devices(kwargs)
    assert kwargs["devices"] == ["/dev/fuse", "/dev/net/tun:/dev/net/tun:rwm"]


class _Engine:
    def __init__(self, info: dict[str, object]) -> None:
        self._info = info

    def info(self) -> dict[str, object]:
        return self._info


def test_gpu_unset_requests_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(docker_client._SANDBOX_GPU_ENV, raising=False)
    kwargs: dict[str, object] = {}
    docker_client._apply_sandbox_gpu(kwargs, _Engine({"Runtimes": {"nvidia": {}}}))
    assert kwargs == {}


def test_nvidia_gpu_is_requested_when_the_toolkit_is_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(docker_client._SANDBOX_GPU_ENV, "NVIDIA")
    kwargs: dict[str, object] = {}
    docker_client._apply_sandbox_gpu(kwargs, _Engine({"Runtimes": {"runc": {}, "nvidia": {}}}))
    (request,) = kwargs["device_requests"]  # type: ignore[misc]
    assert request["Count"] == -1
    assert request["Capabilities"] == [["gpu", "compute", "utility"]]


def test_nvidia_cdi_devices_count_as_a_toolkit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(docker_client._SANDBOX_GPU_ENV, "nvidia")
    kwargs: dict[str, object] = {}
    engine = _Engine(
        {"Runtimes": {"runc": {}}, "DiscoveredDevices": [{"ID": "nvidia.com/gpu=all"}]}
    )
    docker_client._apply_sandbox_gpu(kwargs, engine)
    (request,) = kwargs["device_requests"]  # type: ignore[misc]
    assert request["Driver"] == "cdi"
    assert request["DeviceIDs"] == ["nvidia.com/gpu=all"]


def test_without_the_toolkit_the_sandbox_starts_on_the_cpu(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv(docker_client._SANDBOX_GPU_ENV, "nvidia")
    kwargs: dict[str, object] = {}
    docker_client._apply_sandbox_gpu(kwargs, _Engine({"Runtimes": {"runc": {}}}))
    assert kwargs == {}
    assert "no NVIDIA Container Toolkit" in caplog.text


def test_default_image_is_pinned_by_digest() -> None:
    default = RuntimeSettings.model_fields["image"].default
    assert re.fullmatch(
        r"ghcr\.io/jakobkretz/amberowl-sandbox:[\w.-]+@sha256:[0-9a-f]{64}", default
    ), default


def test_default_image_is_a_published_fork_tag() -> None:
    # The pin may trail IMAGE_TAG while a new image is being published, never lead it.
    workflow = Path(__file__).parents[1] / ".github/workflows/sandbox-fork.yml"
    newest = re.search(r"IMAGE_TAG: (\S+)", workflow.read_text()).group(1)  # type: ignore[union-attr]
    tag = RuntimeSettings.model_fields["image"].default.split(":", 1)[1].split("@")[0]

    def key(value: str) -> tuple[int, ...]:
        return tuple(int(n) for n in re.findall(r"\d+", value))

    assert key(tag) <= key(newest)


def test_installer_pulls_the_same_pinned_image() -> None:
    script = (Path(__file__).parents[1] / "scripts/install.sh").read_text(encoding="utf-8")
    pinned = re.search(r'^STRIX_IMAGE="([^"]+)"$', script, re.MULTILINE)
    assert pinned is not None
    assert pinned.group(1) == RuntimeSettings.model_fields["image"].default
