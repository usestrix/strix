# ADR-0005: Machine-checked evidence adds proof but never blocks a report

**Date**: 2026-12-17 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

Some findings can be proven mechanically: an OAST callback in the sandbox's interaction log, or a `diff_replay` verdict showing another identity got the owner's data. Many true findings have no such machine-checkable form. False positives cost reviewer time; dropped true findings cost far more.

## Decision

Agents may cite OAST tags and authorization replay ids when filing. What checks out is stored on the finding, linked to the proving request ids and coverage rows, and rendered as machine-checked evidence. What does not check out is not rendered in any report; it is flagged to the agent. No check of a well-formed reference can reject or fail a filing (only a malformed one, such as an invalid tag or id or more than 10 per kind, is refused as a validation error), and there is no separate re-validation pass at the end of the scan. Reports do not label findings as unverified.

## Alternatives Considered

### Alternative 1: Report-time gate that rejects unproven findings
- **Pros**: fewer false positives in the report
- **Cons**: drops true findings whose proof is not machine-checkable (logic flaws, most client-side issues)
- **Why not**: losing real findings is worse than a reviewer discarding a weak one

### Alternative 2: End-of-scan re-validation agent
- **Pros**: a second look at every finding
- **Cons**: large extra cost per scan; a re-run can fail for reasons unrelated to the finding (state, rate limits)
- **Why not**: more expensive without a measured gain

## Consequences

### Positive
- Strong findings carry proof a reviewer can check quickly.
- Recall is never reduced by the evidence machinery.

### Negative
- Unproven findings still need human review.

### Risks
- Late OAST callbacks: an open coverage row keeps them from being forgotten.
