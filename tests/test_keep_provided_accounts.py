"""Provided accounts stay usable, and long instructions get a cost note."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.agents.prompt import render_system_prompt
from strix.core.auth_profiles import render_auth_profiles_section
from strix.interface.cli_args import INSTRUCTION_NOTE_CHARS, instruction_size_note


if TYPE_CHECKING:
    from collections.abc import Iterator


RULE = "Keep the provided accounts working."


@pytest.fixture
def no_ablation(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv("STRIX_DISABLED_TOOLS", raising=False)
    yield


@pytest.mark.usefixtures("no_ablation")
@pytest.mark.parametrize("is_root", [True, False])
def test_every_agent_is_told_to_keep_provided_accounts(is_root: bool) -> None:
    prompt = render_system_prompt(is_root=is_root)
    assert RULE in prompt
    assert "only as the last step of your task" in prompt


def test_rule_stays_when_diff_replay_is_switched_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_DISABLED_TOOLS", "diff_replay")
    assert RULE in render_system_prompt()


def test_lost_account_is_not_read_as_a_negative_result() -> None:
    rendered = "\n".join(render_auth_profiles_section([{"name": "user", "has_password": True}]))
    assert "the account is gone or its password changed" in rendered
    assert "do not count authenticated tests as negative" in rendered


def test_short_instructions_get_no_note() -> None:
    assert instruction_size_note(None) is None
    assert instruction_size_note("x" * INSTRUCTION_NOTE_CHARS) is None


def test_long_instructions_get_a_note_and_are_not_changed() -> None:
    brief = "y" * (INSTRUCTION_NOTE_CHARS + 1)
    note = instruction_size_note(brief)
    assert note is not None
    assert "12,001 characters" in note
    assert "docs/usage/instructions.mdx" in note
    assert len(brief) == INSTRUCTION_NOTE_CHARS + 1


@pytest.mark.usefixtures("no_ablation")
def test_rule_does_not_depend_on_the_proxy_tools() -> None:
    assert RULE in render_system_prompt(proxy_tools=False)
