"""Native EVM analysis tools for Strix agents."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from strix.tools.evm.tools import (
    evm_address_privileges,
    evm_call,
    evm_decode,
    evm_fetch_source,
    evm_forge_poc,
    evm_fork,
    evm_inspect_contract,
    evm_simulate,
    evm_slither,
)


if TYPE_CHECKING:
    from agents.tool import Tool


EVM_TOOLS: tuple[Tool, ...] = (
    evm_fork,
    evm_inspect_contract,
    evm_call,
    evm_address_privileges,
    evm_decode,
    evm_simulate,
    evm_fetch_source,
    evm_slither,
    evm_forge_poc,
)

# Skills whose agents get the native EVM tools (contract reads, privilege
# expansion, fork simulation). Other agents keep a smaller toolset; they still
# record wallet artifacts in the shared web3 asset map.
EVM_SKILLS: frozenset[str] = frozenset(
    {
        "hybrid_web3_coordination",
        "ledger_reconciliation",
        "deposit_crediting",
        "card_onchain_race",
        "rewards_refunds_fx",
        "smart_account_wallets",
        "custody_kyc_boundary",
        "signing_ux_trust",
        "foundry_fork",
    }
)

# Run-context key: whether the calling agent was built with the EVM tools.
# Tools are fixed when an agent is built, so ``load_skill`` uses this to tell an
# agent without them to delegate EVM work instead of looking for tools it lacks.
EVM_TOOLS_CONTEXT_KEY = "evm_tools"


def is_evm_skill(skill: str) -> bool:
    return skill.rsplit("/", 1)[-1] in EVM_SKILLS


def agent_has_evm_tools(agent: Any) -> bool:
    names = {getattr(tool, "name", None) for tool in getattr(agent, "tools", None) or ()}
    return any(tool.name in names for tool in EVM_TOOLS)


__all__ = [
    "EVM_SKILLS",
    "EVM_TOOLS",
    "EVM_TOOLS_CONTEXT_KEY",
    "agent_has_evm_tools",
    "evm_address_privileges",
    "evm_call",
    "evm_decode",
    "evm_fetch_source",
    "evm_forge_poc",
    "evm_fork",
    "evm_inspect_contract",
    "evm_simulate",
    "evm_slither",
    "is_evm_skill",
]
