"""The sandbox container runs an init as PID 1 unless ``STRIX_SANDBOX_INIT`` turns it off."""

from __future__ import annotations

import pytest

from strix.runtime import docker_client


def test_init_is_on_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRIX_SANDBOX_INIT", raising=False)
    kwargs: dict[str, object] = {}
    docker_client._apply_init(kwargs)
    assert kwargs == {"init": True}


@pytest.mark.parametrize("value", ["0", "false", " No "])
def test_init_can_be_turned_off(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("STRIX_SANDBOX_INIT", value)
    kwargs: dict[str, object] = {}
    docker_client._apply_init(kwargs)
    assert kwargs == {}
