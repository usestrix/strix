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


def test_default_image_matches_the_fork_image_workflow() -> None:
    workflow = Path(__file__).parents[1] / ".github/workflows/sandbox-fork.yml"
    tag = re.search(r"IMAGE_TAG: (\S+)", workflow.read_text()).group(1)  # type: ignore[union-attr]
    default = RuntimeSettings.model_fields["image"].default
    assert default == f"ghcr.io/jakobkretz/strix-sandbox:{tag}"
