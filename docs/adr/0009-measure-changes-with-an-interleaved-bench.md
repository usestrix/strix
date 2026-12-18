# ADR-0009: Measure scan changes with an interleaved A/B bench

**Date**: 2026-12-14 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

LLM scans are noisy: one run finds a bug, the next misses it. Changes to prompts and tools must make scans better and not more expensive, and single runs or tuning against one well-known target cannot show that.

## Decision

`benchmarks/run_bench.py` runs variants interleaved, each against a fresh bench app in its own directory, with a per-scan and a batch budget. Variants switch tools off (`STRIX_DISABLED_TOOLS`) or add engagement briefs. A run counts only if it is valid (exit code, tools as configured, the app received requests). The verdict follows a rule fixed before the runs: no more false positives, and recall higher in every run or a bug turned from rarely to reliably found. Fewer than three valid runs per side, unequal valid run counts, or any bug found in at least half the runs fewer make the result inconclusive.

## Alternatives Considered

### Alternative 1: Judge changes from single scans
- **Pros**: cheap
- **Cons**: noise dominates
- **Why not**: cannot separate a real gain from luck

### Alternative 2: Tune against a public vulnerable app
- **Pros**: many known bugs
- **Cons**: models may know its answers; tuning overfits
- **Why not**: gains would not carry over to real targets

## Consequences

### Positive
- Changes get a pre-registered verdict on false positives and recall; cost is reported beside it.

### Negative
- Each bench run costs real LLM budget, so it runs only for changes that affect scan behaviour.

### Risks
- One bench app biases results: variants and targets should grow over time.
