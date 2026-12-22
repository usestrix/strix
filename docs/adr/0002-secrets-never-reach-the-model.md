# ADR-0002: Secrets never reach the model

**Date**: 2026-12-15 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

User credentials (`--auth-profile`, `--secret`) and secrets found in the target used to travel to the LLM provider in prompts and tool output, and were written verbatim into reports. A pentest tool must not leak the credentials it is given or the keys it finds.

## Decision

Secrets live in an in-memory vault. Agents only see placeholders such as `{{secret:alice.password}}` or `{{secret:found.aws_access_key.1a2b3c4d}}`; tools substitute the real value locally right before they act. Everything coming back (tool results, every model request, logs, all report formats) is masked again, including encoded forms.

## Alternatives Considered

### Alternative 1: Redact only in reports
- **Pros**: simple, one place
- **Cons**: the LLM provider still receives every secret
- **Why not**: does not stop the leak that matters most

### Alternative 2: Trust the provider's data handling
- **Pros**: no code
- **Cons**: secrets leave the engagement boundary
- **Why not**: incompatible with keeping engagement data under the tester's control

## Consequences

### Positive
- Credentials and found keys stay local; a single in-scope proof still works through substitution.
- `run.json` counts any secret that slipped into a model request (`secret_scrub_hits`).

### Negative
- Substitution needs care in shell commands: unparseable quoting, and a value an inner shell could run as code or that would change inside a quoted URL or JSON body, is refused with a hint instead of sent.
- Agents cannot reason about the literal value of a secret.

### Risks
- A secret format not recognised by the scanner passes through: the last-line scrub on every model request limits this to unknown formats.
