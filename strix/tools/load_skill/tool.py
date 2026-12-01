"""``load_skill`` — fetch skill reference material into the conversation."""

from __future__ import annotations

from agents import RunContextWrapper, function_tool

from strix.skills import load_skills, validate_requested_skills
from strix.tools.evm import EVM_TOOLS_CONTEXT_KEY, is_evm_skill


@function_tool(timeout=10)
async def load_skill(ctx: RunContextWrapper, skills: list[str]) -> str:
    """Return the markdown body of one or more skills as reference material.

    Use this when you need exact syntax / workflow / payload guidance
    right before acting on a technology that wasn't preloaded for your
    agent. The skill content lands inline as a tool result — no
    permanent prompt change, just in-conversation reference.

    For permanent skill assignment, pass ``skills=[…]`` to
    ``create_agent`` when spawning a specialist child instead.

    Args:
        skills: List of skill names (e.g. ``["xss", "sql_injection"]``).
            Max 5. Names match the bare files under
            ``strix/skills/<category>/<name>.md``.
    """
    requested = list(skills or [])
    err = validate_requested_skills(requested)
    if err:
        return f"load_skill: {err}"
    context = ctx.context if isinstance(ctx.context, dict) else {}
    contents = load_skills(
        requested,
        supports_images=context.get("supports_images", True),
        coverage_tools=context.get("coverage_tools", True),
    )
    if not contents:
        return "load_skill: no content loaded for requested skills."
    sections = [f"## Skill: {name}\n\n{body}" for name, body in contents.items()]
    evm_skills = [name for name in requested if is_evm_skill(name)]
    if evm_skills and not context.get(EVM_TOOLS_CONTEXT_KEY, False):
        sections.insert(0, _evm_delegation_note(evm_skills))
    return "\n\n---\n\n".join(sections)


def _evm_delegation_note(evm_skills: list[str]) -> str:
    names = ", ".join(f'"{name.rsplit("/", 1)[-1]}"' for name in evm_skills)
    return (
        "## Note: you do not have the evm_* tools\n\n"
        "An agent's tools are fixed when it is created, so loading these skills gives you "
        "the playbook but not the EVM tools it refers to (evm_fork, evm_inspect_contract, "
        "evm_address_privileges, evm_simulate, ...). Do not report them as unavailable: "
        "delegate the on-chain steps to a child via create_agent with "
        f"skills=[{names}] — that child gets the evm_* tools. Keep recording wallet "
        "artifacts with record_web3_asset yourself."
    )
