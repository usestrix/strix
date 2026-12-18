# ADR-0006: Every agent reads the user's instructions verbatim

**Date**: 2026-12-17 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

The `--instruction` text used to be the root agent's first message. Sub-agents never saw it, and context compaction could drop it. Business rules, roles and constraints in it (for example accounts that must survive the scan) matter to every agent that sends requests.

## Decision

The instructions are a USER INSTRUCTIONS block of the per-run scope prompt, placed after the prompt-cache point, so every agent reads them verbatim and they survive compaction. Strix prints a cost note at start when the text passes about 12,000 characters; nothing is cut.

## Alternatives Considered

### Alternative 1: Keep them in the root agent's first message
- **Pros**: cheapest
- **Cons**: sub-agents work without the brief; compaction loses it
- **Why not**: constraints are ignored by the agents that act

### Alternative 2: Summarise the brief for sub-agents
- **Pros**: fewer tokens per agent
- **Cons**: the summary drops exactly the details that matter (account names, forbidden actions)
- **Why not**: lossy where precision is needed

## Consequences

### Positive
- Constraints reach every agent; the brief costs roughly one cache write and cheap cache reads per agent.

### Negative
- Without provider prompt caching, a long brief is paid on every turn of every agent.

### Risks
- Very long briefs: the start-up note and the docs keep users to one or two pages.
