# ADR-0030: A re-test repeats the fixed checks and compares them problem by problem

**Date**: 2026-12-23
**Status**: accepted
**Deciders**: fork maintainer

## Context

Since ADR-0029 the same basic checks run in every scan of a web target and store equal results for equal targets. A re-test ignored them: agents spent tokens on testing again whether a header is set, and nothing said what else had changed. The dangerous mistake of a comparison is to call something fixed because the new check was blocked or looked elsewhere.

## Decision

A re-test runs the fixed checks again when the earlier run has a readable `checks.json`, at the depth of that run. `strix/core/checks/compare.py` splits the results into single problems with a stable key and gives each one status: `unchanged`, `new`, `gone`, `fixed` or `not_compared`.

- `fixed` needs a new check that ran to its end and measured the place of the problem. If the place itself is missing (the cookie is not set, port 80 is closed), it is `gone`.
- Everything else is `not_compared` with a reason: a blocked or partial check, a start page that now answers with an error, a place that could not be measured, another target, changed rules of the check (`CheckSpec.rules`). Weaknesses rated by testssl also need the same depth, rate limit setting and sandbox image.
- A finding that the checks filed and no agent changed gets its verdict from the comparison. A verdict that an agent already recorded stays.
- What is new and not proven goes to the root agent in one short message. A re-test leaves no coverage rows for the checks.

The report lists only what a check proves by itself. `retest.json` and the web page hold every row.

## Alternatives Considered

### Alternative 1: Compare the stored results as a whole
- **Pros**: no keys to define.
- **Cons**: one flag fixed on a cookie looks like one old problem gone and one new problem.
- **Why not**: the answer per problem is what a re-test is for.

### Alternative 2: Require an equal fingerprint of both runs
- **Pros**: simplest proof of equal conditions.
- **Cons**: any update of amberowl or its image would end every comparison.
- **Why not**: a rule number per check says exactly when results are no longer comparable.

### Alternative 3: Leave the verdicts to the agents
- **Pros**: one source of verdicts.
- **Cons**: pays a model for repeating a measurement.
- **Why not**: the check that proved the problem can prove that it is gone.

## Consequences

### Positive
- The basics of a re-test cost nearly no tokens and give the same answer every time.
- New basic problems show up in a re-test too.

### Negative
- Whoever changes how a check judges must raise its rule number.
- Runs from before ADR-0029, and `--checks classic`, have nothing to compare.

### Risks
- A stored `checks.json` can be damaged or planted. It is read with a size limit, checked entry by entry, and never adds a target: only the targets of the re-test are requested.
