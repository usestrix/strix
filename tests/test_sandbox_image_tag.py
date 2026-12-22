"""An image pulled by digest gets its tag locally, without ever stopping a scan."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any

import pytest
from docker.errors import APIError, ImageNotFound

from strix.interface import environment


NAME = "ghcr.io/acme/sandbox:1.4.2-fork.3"
PINNED = f"{NAME}@sha256:{'a' * 64}"


class _Docker:
    """Images by reference; a pull adds the pulled reference only, like Docker does."""

    def __init__(self, *present: str, tag_error: Exception | None = None) -> None:
        self.present = set(present)
        self.pulled: list[str] = []
        self.tagged: list[tuple[str, str, str]] = []
        self._tag_error = tag_error
        self.images = self
        self.api = SimpleNamespace(pull=self._pull)

    def _pull(self, image: str, **_kwargs: Any) -> list[dict[str, str]]:
        self.pulled.append(image)
        self.present.add(image)
        return []

    def get(self, reference: str) -> Any:
        if reference not in self.present:
            raise ImageNotFound(reference)

        def tag(repository: str, tag: str) -> bool:
            if self._tag_error is not None:
                raise self._tag_error
            self.tagged.append((reference, repository, tag))
            self.present.add(f"{repository}:{tag}")
            return True

        return SimpleNamespace(tag=tag)


def _prepare(monkeypatch: pytest.MonkeyPatch, docker: _Docker, image: str = PINNED) -> None:
    settings = SimpleNamespace(runtime=SimpleNamespace(image=image))
    monkeypatch.setattr(environment, "check_docker_connection", lambda: docker)
    monkeypatch.setattr(environment, "load_settings", lambda: settings)

    environment.pull_docker_image()


def test_a_pulled_image_gets_its_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()

    _prepare(monkeypatch, docker)

    assert docker.pulled == [PINNED]
    assert docker.tagged == [(PINNED, "ghcr.io/acme/sandbox", "1.4.2-fork.3")]


def test_an_image_pulled_earlier_gets_its_tag_once(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker(PINNED)

    _prepare(monkeypatch, docker)
    _prepare(monkeypatch, docker)

    assert docker.pulled == []
    assert len(docker.tagged) == 1


def test_a_tag_in_use_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker(NAME)

    _prepare(monkeypatch, docker)

    assert docker.pulled == [PINNED]
    assert docker.tagged == []


@pytest.mark.parametrize(
    "image",
    [
        NAME,
        "sandbox",
        f"ghcr.io/acme/sandbox@sha256:{'a' * 64}",
        f"localhost:5000/sandbox@sha256:{'a' * 64}",
    ],
)
def test_an_image_without_both_tag_and_digest_is_not_tagged(
    monkeypatch: pytest.MonkeyPatch, image: str
) -> None:
    docker = _Docker()

    _prepare(monkeypatch, docker, image)

    assert docker.pulled == [image]
    assert docker.tagged == []


def test_a_registry_port_is_not_read_as_the_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()

    _prepare(monkeypatch, docker, f"localhost:5000/sandbox:v1@sha256:{'a' * 64}")

    assert [entry[1:] for entry in docker.tagged] == [("localhost:5000/sandbox", "v1")]


@pytest.mark.parametrize("error", [APIError("read-only"), OSError("daemon gone")])
def test_a_failed_tag_is_logged_and_the_scan_goes_on(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, error: Exception
) -> None:
    docker = _Docker(tag_error=error)

    with caplog.at_level(logging.WARNING, logger=environment.__name__):
        _prepare(monkeypatch, docker)

    assert NAME in caplog.text
