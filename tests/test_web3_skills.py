"""Tests for the hybrid web2/web3 skill pack."""

from __future__ import annotations

import re

import pytest

from strix.agents import factory
from strix.agents.prompt import render_system_prompt
from strix.skills import (
    get_all_skill_names,
    get_available_skills,
    load_skills,
    validate_requested_skills,
)
from strix.tools.evm import EVM_TOOLS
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
