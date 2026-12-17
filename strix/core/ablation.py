"""Tools a benchmark run may switch off, to measure what they add.

``STRIX_DISABLED_TOOLS=diff_replay,probe_anomalies`` leaves those tools out of
every agent and drops every sentence of the system prompt and the skills that
mentions them, so the agent is not told about a tool it does not have. Only
the tools below can be switched off: they are optional helpers whose prompt
mentions are gated, and a name outside this list is an error rather than a
silent no-op variant.
"""

from __future__ import annotations

from strix.config.loader import load_settings


ABLATABLE_TOOLS: frozenset[str] = frozenset(
    {
        "diff_replay",
        "probe_anomalies",
        "record_invariant",
        "list_invariants",
        "record_attempt",
        "record_target_fact",
        "get_prior_target_facts",
    }
)


class UnknownDisabledToolError(ValueError):
    """``STRIX_DISABLED_TOOLS`` names a tool that cannot be switched off."""


def disabled_tools() -> frozenset[str]:
    """The tools this run leaves out; raises on a name that cannot be switched off."""
    names = frozenset(load_settings().runtime.disabled_tools)
    unknown = sorted(names - ABLATABLE_TOOLS)
    if unknown:
        raise UnknownDisabledToolError(
            f"STRIX_DISABLED_TOOLS names {', '.join(unknown)}; only "
            f"{', '.join(sorted(ABLATABLE_TOOLS))} can be switched off"
        )
    return names
