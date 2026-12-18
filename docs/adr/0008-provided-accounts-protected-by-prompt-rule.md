# ADR-0008: Provided test accounts are protected by a prompt rule

**Date**: 2026-12-18 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

Agents could delete or lock their own provided test account early in a scan and lose every authenticated surface. The action check treats changes to the tester's own and provisioned objects as safe by design, and most traffic goes through the shell and the browser, which no request-level check sees.

## Decision

One rule in every agent's system prompt: actions that end an account's access (delete, deactivate, password, email or MFA change, revoking all sessions) go on an account the agent registered itself; on a provided account only as the last step of its task and only when no own account exists. The re-authentication guidance for provided auth profiles adds: if logging in again fails because the account is gone, the agent notes it, continues with its own account and does not count authenticated tests as negative.

## Alternatives Considered

### Alternative 1: Request-blocking guard for account-ending endpoints
- **Pros**: enforced, not advisory
- **Cons**: misses shell and browser traffic; blocks legitimate IDOR-on-delete tests
- **Why not**: incomplete and harmful to coverage

### Alternative 2: Make the action judge stop on account changes
- **Pros**: reuses existing machinery
- **Cons**: frequent approval stops in headless runs; the judge only sees some tools
- **Why not**: slows scans and still incomplete

## Consequences

### Positive
- About 50 cached tokens per agent; account-ending flaws remain testable on the agent's own account.

### Negative
- Advisory: a model can still ignore it.

### Risks
- Targets without self sign-up and a single account get account-ending tests only at the end: the questionnaire asks which accounts must survive.
