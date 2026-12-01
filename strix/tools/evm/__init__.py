"""Native EVM analysis tools for Strix agents."""

from __future__ import annotations

from typing import TYPE_CHECKING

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

__all__ = [
    "EVM_TOOLS",
    "evm_address_privileges",
    "evm_call",
    "evm_decode",
    "evm_fetch_source",
    "evm_forge_poc",
    "evm_fork",
    "evm_inspect_contract",
    "evm_simulate",
    "evm_slither",
]
