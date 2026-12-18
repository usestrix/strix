# ADR-0007: Target facts are evidence-backed and read only on request

**Date**: 2026-12-17 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

Repeated scans of the same target rediscover its technology stack every time. Carrying conclusions between runs is risky: an old "not vulnerable" can suppress testing, and stale data can steer agents. Stored text from a target is also untrusted input.

## Decision

`record_target_fact` stores only what the target is built from (technology, framework, server, auth scheme, API style, hosting) with the evidence it was seen in. Words that judge security are refused, facts without evidence are not stored, and text is cleaned and redacted. `get_prior_target_facts` returns facts from the latest completed run of the same target (at most 90 days old), dated and marked as possibly outdated; nothing enters a prompt unless an agent asks, and facts never widen scope.

## Alternatives Considered

### Alternative 1: Inject prior facts into every prompt
- **Pros**: no tool call needed
- **Cons**: cost on every agent, stale data steers every agent
- **Why not**: pays for data most agents do not need

### Alternative 2: Carry findings and verdicts between runs
- **Pros**: faster re-scans
- **Cons**: old verdicts suppress re-testing after the target changed
- **Why not**: risks missing new or regressed findings

## Consequences

### Positive
- Re-scans can skip fingerprinting without inheriting conclusions.

### Negative
- Agents have to call a tool to benefit.

### Risks
- Prompt injection via stored text: facts are cleaned, framed as data and can be switched off (`STRIX_DISABLED_TOOLS`).
