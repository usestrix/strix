# ADR-0003: Engagement data stays away from third parties by default

**Date**: 2026-12-16 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

Several paths sent engagement data to third parties: usage telemetry, web search queries naming the target, a fetch service that would itself request the target, and skills that exfiltrated command output to public OAST servers. Some outside traffic is needed (the LLM provider, package mirrors), but target data and secrets must not leave.

## Decision

Telemetry is off unless `STRIX_TELEMETRY=1`. Web search and fetch refuse queries or URLs that name a scan target unless `STRIX_WEB_SEARCH_ALLOW_TARGET=true`. Skills prove blind callbacks with a fixed tag only; out-of-band data goes only to a self-hosted `STRIX_OAST_SERVER`. Docs recommend a self-hosted OAST server for real engagements.

## Alternatives Considered

### Alternative 1: Block all outbound traffic except the LLM
- **Pros**: strongest guarantee
- **Cons**: breaks package installs, OSINT engagements and public OAST checks
- **Why not**: too restrictive as a default; `--hard-scope` (ADR-0004) offers it on request

### Alternative 2: Keep upstream defaults, document the risk
- **Pros**: no behaviour change
- **Cons**: data leaves unless every user reads and configures
- **Why not**: unsafe default

## Consequences

### Positive
- A default scan sends no target data to search providers or telemetry.

### Negative
- OSINT-style engagements need an explicit opt-in.

### Risks
- New tools could add egress paths: new tools are reviewed against this ADR.
