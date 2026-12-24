"""What the sandbox container is created with: rights, network, limits, labels."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from docker import errors as docker_errors  # type: ignore[import-untyped, unused-ignore]

from strix.core import scope_policy
from strix.core.scope_policy import ScopePolicy
from strix.runtime.docker_client import StrixDockerSandboxClient


if TYPE_CHECKING:
    from collections.abc import Iterator

IMAGE = "ghcr.io/example/sandbox:1"


@pytest.fixture(autouse=True)
def _plain_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in ("MEM_LIMIT", "SHM_SIZE", "CPUS", "PIDS_LIMIT", "LOG_MAX_SIZE", "LOG_MAX_FILE"):
        monkeypatch.delenv(f"STRIX_SANDBOX_{name}", raising=False)
    for name in ("DOCKER_SANDBOX_NETWORK", "DOCKER_SANDBOX_DEVICES", "SANDBOX_GPU"):
        monkeypatch.delenv(f"STRIX_{name}", raising=False)
    for name in ("RUN_ID", "RUN_TYPE"):
        monkeypatch.delenv(f"STRIX_{name}", raising=False)
    yield
    scope_policy.set_scan_scope(None)


class _Docker:
    """Notes what would be created. The image is there unless ``missing``."""

    def __init__(self, *, missing: bool = False) -> None:
        self.created: dict[str, Any] = {}
        self.pulled: list[tuple[str, str | None]] = []
        self._there = not missing
        self.images = SimpleNamespace(get=self._get, pull=self._pull)
        self.containers = SimpleNamespace(create=self._create)

    def _get(self, _name: str) -> object:
        if not self._there:
            raise docker_errors.ImageNotFound("no such image")
        return object()

    def _pull(self, repo: str, *, tag: str | None, all_tags: bool) -> None:
        assert not all_tags
        self.pulled.append((repo, tag))
        self._there = True

    def _create(self, **kwargs: Any) -> Any:
        self.created = kwargs
        return SimpleNamespace(short_id="abc")


async def _create(
    engine: _Docker | None = None, mounts: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    engine = engine or _Docker()
    client = StrixDockerSandboxClient(cast("Any", engine))
    client.strix_bind_mounts = mounts
    await client._create_container(IMAGE, exposed_ports=(48080,))
    return engine.created


async def test_the_proxy_port_is_only_open_on_this_computer() -> None:
    created = await _create()
    assert list(created["ports"].values()) == [("127.0.0.1", None)]


async def test_the_container_gets_no_more_rights_than_raw_sockets_need() -> None:
    created = await _create()
    assert sorted(created["cap_add"]) == ["NET_ADMIN", "NET_RAW"]
    assert not created.get("privileged")
    assert "devices" not in created
    assert "security_opt" not in created
    assert "entrypoint" not in created  # the image's own one starts the proxy
    assert created["init"] is True


async def test_under_a_hard_scope_nothing_in_the_container_can_change_its_network() -> None:
    target = {"type": "web_application", "details": {"target_url": "https://shop.example.com"}}
    scope_policy.set_scan_scope(ScopePolicy.build([target], [], []))
    created = await _create()
    assert created["cap_add"] == []
    assert created["cap_drop"] == ["NET_ADMIN", "NET_RAW"]
    assert created["environment"]["STRIX_HARD_SCOPE"] == "1"


async def test_an_own_network_replaces_the_published_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_DOCKER_SANDBOX_NETWORK", " lab ")
    created = await _create()
    assert created["network"] == "lab"
    assert "ports" not in created


async def test_a_missing_image_is_pulled_with_its_tag_only() -> None:
    engine = _Docker(missing=True)
    await _create(engine)
    assert engine.pulled == [("ghcr.io/example/sandbox", "1")]


async def test_nested_sources_land_on_top_and_stay_read_only() -> None:
    mounts = [
        {"source": "/src/app/docs", "target": "/workspace/app/docs", "read_only": False},
        {"source": "/src/app", "target": "/workspace/app", "read_only": True},
    ]
    created = await _create(mounts=mounts)
    assert [(m["Target"], m["ReadOnly"]) for m in created["mounts"]] == [
        ("/workspace/app", True),
        ("/workspace/app/docs", False),
    ]


async def test_the_log_of_the_container_is_bounded_unless_turned_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert (await _create())["log_config"].config == {"max-size": "50m", "max-file": "3"}
    monkeypatch.setenv("STRIX_SANDBOX_LOG_MAX_SIZE", "off")
    assert "log_config" not in await _create()


async def test_limits_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    created = await _create()
    assert not {"mem_limit", "shm_size", "nano_cpus", "pids_limit"} & created.keys()
    for name, value in {
        "MEM_LIMIT": "4g",
        "SHM_SIZE": "1g",
        "CPUS": "1.5",
        "PIDS_LIMIT": "512",
    }.items():
        monkeypatch.setenv(f"STRIX_SANDBOX_{name}", value)
    created = await _create()
    assert (created["mem_limit"], created["shm_size"]) == ("4g", "1g")
    assert (created["nano_cpus"], created["pids_limit"]) == (1_500_000_000, 512)


@pytest.mark.parametrize("cpus", ["many", "0", "-1", "inf", "nan", "1e30"])
async def test_an_unusable_cpu_limit_is_left_out(
    monkeypatch: pytest.MonkeyPatch, cpus: str
) -> None:
    monkeypatch.setenv("STRIX_SANDBOX_CPUS", cpus)
    assert "nano_cpus" not in await _create()


async def test_the_container_names_the_run_it_belongs_to(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "labels" not in await _create()
    monkeypatch.setenv("STRIX_RUN_ID", "run-1")
    monkeypatch.setenv("STRIX_RUN_TYPE", "bench")
    created = await _create()
    assert created["labels"] == {"strix-run-id": "run-1", "strix-run-type": "bench"}
