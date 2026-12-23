"""The parts that CI splits the suite into (``--shard``, see conftest.py)."""

from __future__ import annotations

import random
from types import SimpleNamespace
from typing import Any

import pytest

from tests.conftest import pytest_collection_modifyitems


def _part(shard: str, names: list[str]) -> list[str]:
    items: list[Any] = [SimpleNamespace(nodeid=name) for name in names]
    hook = SimpleNamespace(pytest_deselected=lambda items: None)  # noqa: ARG005
    config: Any = SimpleNamespace(getoption=lambda _name: shard, hook=hook)
    pytest_collection_modifyitems(config, items)
    return [item.nodeid for item in items]


@pytest.mark.parametrize("count", [0, 3, 4, 41])
def test_every_test_is_in_exactly_one_part(count: int) -> None:
    names = [f"tests/test_x.py::test_{number}" for number in range(count)]
    found: list[str] = []
    for number in range(1, 5):
        # Each job collects on its own, so the order can differ.
        found += _part(f"{number}/4", random.sample(names, count))
    assert sorted(found) == sorted(names)


def test_without_the_option_everything_runs_in_the_given_order() -> None:
    assert _part("", ["b", "a"]) == ["b", "a"]


@pytest.mark.parametrize("shard", ["0/4", "5/4", "1", "1/", "a/b", "-1/4"])
def test_a_wrong_part_stops_instead_of_running_nothing(shard: str) -> None:
    with pytest.raises(pytest.UsageError, match="N/TOTAL"):
        _part(shard, ["a"])
