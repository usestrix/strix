# ADR-0029: Standard checks run as code beside the agents

**Date**: 2026-12-23
**Status**: accepted
**Deciders**: fork maintainer

## Context

Which standard tests a scan ran was up to the agents. Two scans of the same target could differ in whether anyone looked at security headers, cookies, CORS, TLS or exposed files, and an agent that did look paid model costs for work that needs no judgement. Results of two scans could not be compared for these areas.

## Decision

`strix/core/checks/` runs a fixed list of checks in the sandbox as soon as it is up, beside the agents and without a model. A small client only fetches; pure functions on the host judge the answers. The results go three ways:

- what the output proves by itself is filed as a finding from a fixed template, with a fixed CVSS vector;
- what needs judgement becomes a coverage row and one short message to the root agent;
- everything is stored in `checks.json`, sorted, with a fingerprint of what decides about the results. Two equal runs differ only in the blocks `run` (time) and `filed` (numbers of the findings).

A check that was blocked, timed out or stopped is never reported as clean. `--checks classic` leaves the checks out, so that both ways can be compared. A scan of code changes and a resumed scan from before this change run without them. In a re-test they compare, see [ADR-0030](0030-a-re-test-compares-the-fixed-checks.md).

## Alternatives Considered

### Alternative 1: Ask for the checks in the prompt
- **Pros**: no new code.
- **Cons**: costs tokens in every scan, and an agent can still skip or shorten them.
- **Why not**: this was the state before.

### Alternative 2: A rule language for checks, or only nuclei templates
- **Pros**: new checks without Python.
- **Cons**: a second language to test and secure; results depend on a template set that changes.
- **Why not**: plain functions with stored answers are easier to test. Scanner templates can be added as one more check.

### Alternative 3: Send the raw output to the root agent
- **Pros**: nothing is lost.
- **Cons**: thousands of tokens that stay in the context for the whole scan.
- **Why not**: the summary names what is open, and the rows hold the rest.

## Consequences

### Positive
- The same basics are covered in every scan of a web target, in every mode, at no model cost.
- Equal targets give equal results, so a later run can be compared entry by entry.

### Negative
- The checks see the start page without a login. What lies behind it stays the work of the agents.
- The requests do not appear in the proxy history, except with an upstream proxy.

### Risks
- Text of the target reaches the root agent. It is shortened, stripped of markup and labelled as data; values of cookies and files are never included.
- More load on the target. The requests of the checks run one after another, keep to half of `--rate-limit`, and stop at a 429 or 503. testssl cannot be slowed down, so with a rate limit only its short set runs.
