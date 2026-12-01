"""Tests for the hybrid web2/web3 skill pack."""

from __future__ import annotations

import json
import re

import pytest
from agents.tool_context import ToolContext

from strix.agents import factory
from strix.agents.prompt import render_system_prompt
from strix.skills import (
    get_all_skill_names,
    get_available_skills,
    load_skills,
    validate_requested_skills,
)
from strix.tools.evm import EVM_TOOLS, EVM_TOOLS_CONTEXT_KEY, agent_has_evm_tools
from strix.tools.load_skill.tool import load_skill
from strix.tools.web3_assets import VALID_KINDS
from strix.utils.resource_paths import get_strix_resource_path


WEB3_SKILLS = {
    "hybrid_web3_coordination",
    "ledger_reconciliation",
    "deposit_crediting",
    "card_onchain_race",
    "rewards_refunds_fx",
    "smart_account_wallets",
    "custody_kyc_boundary",
    "signing_ux_trust",
}
NEW_SKILLS = {*WEB3_SKILLS, "foundry_fork"}
# Backticked words in the playbook that are neither skills, tools nor asset kinds.
_PLAYBOOK_TERMS = {
    "needs_follow_up",
    "key_material_recoverable",
    "linked_to",
    "details",
    "seams",
    "watch_tokens",
    "watch_accounts",
}


def test_web3_skills_are_selectable_and_unambiguous() -> None:
    assert get_all_skill_names() >= NEW_SKILLS
    assert {s["name"] for s in get_available_skills()["web3"]} == WEB3_SKILLS
    assert validate_requested_skills(sorted(NEW_SKILLS), max_skills=None) is None


@pytest.mark.parametrize("name", sorted(NEW_SKILLS))
def test_skill_has_frontmatter_and_fork_only_rule(name: str) -> None:
    category = "tooling" if name == "foundry_fork" else "web3"
    path = get_strix_resource_path("skills") / category / f"{name}.md"
    text = path.read_text(encoding="utf-8")
    assert re.match(r"^---\nname: [a-z0-9-]+\ndescription: .{40,}\n---\n", text)
    body = load_skills([f"{category}/{name}"])[name]
    assert not body.startswith("---")
    assert "{{" not in body
    assert "fork" in body.lower()


def test_seam_analyst_skill_set_fits_one_agent() -> None:
    seam = ["ledger_reconciliation", "deposit_crediting", "card_onchain_race", "foundry_fork"]
    assert validate_requested_skills([*seam, "race_conditions"]) is None


def test_coordination_playbook_names_only_existing_skills_and_tools() -> None:
    body = load_skills(["hybrid_web3_coordination"])["hybrid_web3_coordination"]
    root_tools = factory.build_strix_agent(is_root=True).tools
    evm_child_tools = factory.build_strix_agent(is_root=False, skills=["foundry_fork"]).tools
    tool_names = {tool.name for tool in [*root_tools, *evm_child_tools]}
    known = get_all_skill_names() | tool_names | set(VALID_KINDS) | _PLAYBOOK_TERMS
    backticked = set(re.findall(r"`([a-z0-9]+(?:_[a-z0-9]+)*)`", body))
    assert backticked <= known
    spawned: set[str] = set()
    for group in re.findall(r"skills=\[([^\]]*)\]", body):
        spawned |= set(re.findall(r'"([a-z0-9_]+)"', group))
    assert spawned
    assert spawned <= get_all_skill_names()
    for tool in ("evm_address_privileges", "evm_simulate", "record_web3_asset"):
        assert f"`{tool}" in body


def test_evm_tools_only_for_web3_children() -> None:
    evm = {tool.name for tool in EVM_TOOLS}
    assets = {"record_web3_asset", "list_web3_assets"}

    def names(**kwargs: object) -> set[str]:
        return {tool.name for tool in factory.build_strix_agent(**kwargs).tools}  # type: ignore[arg-type]

    root = names(is_root=True)
    web = names(is_root=False, skills=["idor"])
    contracts = names(is_root=False, skills=["web3/smart_account_wallets"])
    assert assets <= root
    assert assets <= web
    assert not evm & root
    assert not evm & web
    assert evm <= contracts


def test_root_prompt_points_hybrid_targets_at_the_playbook() -> None:
    root = render_system_prompt(is_root=True)
    child = render_system_prompt(is_root=False)
    assert 'load_skill(["hybrid_web3_coordination"])' in root
    assert "hybrid_web3_coordination" not in child.split("<available_skills>")[0]
    for name in WEB3_SKILLS:
        assert name in root


async def _load_skill(context: dict[str, object], skills: list[str]) -> str:
    args = {"skills": skills}
    ctx = ToolContext(
        context=context,
        tool_name="load_skill",
        tool_call_id="call_test_1",
        tool_arguments=json.dumps(args),
    )
    return str(await load_skill.on_invoke_tool(ctx, json.dumps(args)))


def test_agent_has_evm_tools_matches_built_toolset() -> None:
    assert not agent_has_evm_tools(factory.build_strix_agent(is_root=True))
    assert not agent_has_evm_tools(factory.build_strix_agent(is_root=False, skills=["idor"]))
    assert agent_has_evm_tools(factory.build_strix_agent(is_root=False, skills=["foundry_fork"]))


@pytest.mark.asyncio
async def test_load_skill_tells_agent_without_evm_tools_to_delegate() -> None:
    # The root never gets the evm_* tools, so loading a web3 playbook mid-run
    # must point it at a child instead of leaving it to report them missing.
    out = await _load_skill({EVM_TOOLS_CONTEXT_KEY: False}, ["hybrid_web3_coordination"])
    assert "you do not have the evm_* tools" in out
    assert 'skills=["hybrid_web3_coordination"]' in out
    assert "## Skill: hybrid_web3_coordination" in out


@pytest.mark.asyncio
async def test_load_skill_no_delegation_note_when_agent_has_evm_tools() -> None:
    with_tools = await _load_skill({EVM_TOOLS_CONTEXT_KEY: True}, ["hybrid_web3_coordination"])
    plain = await _load_skill({EVM_TOOLS_CONTEXT_KEY: False}, ["idor"])
    assert "you do not have the evm_* tools" not in with_tools
    assert "you do not have the evm_* tools" not in plain
