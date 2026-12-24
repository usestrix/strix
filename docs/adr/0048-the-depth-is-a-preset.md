# ADR-0048: The scan depth is a preset for the checks, and each value can be changed

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

`quick`, `standard` and `deep` decided in six places how far the fixed checks go: ports, hidden paths, nuclei templates, TLS, git history, and the baseline topics of the agents. Nobody could see these values, and only one of them could be changed (`--all-ports`, deep scans only). Someone who wants the long path search in an otherwise quick scan had to take everything else of `deep` too.

## Decision

`strix/core/checks/levels.py` holds the values of every depth in one table. `--check-level NAME=VALUE` changes one of them.

- **Checks take their own level**, not the depth. Time limits belong to the level, except for source code: standard and deep read the same history with different time, so its limit stays with the depth and is at least that of `standard` when the history is read.
- **What is stored.** `run.json` holds only the changes, because the TUI and the web page can still change the depth after the options are read. `checks.json` holds the resolved levels.
- **Resuming** keeps the levels of the run. `--check-level` is refused there, because results of different levels would mix.
- **A re-test** takes the levels of the earlier scan, as it takes its depth (ADR-0030). Asking for all ports needs the consent of the new scan, otherwise it asks for 1000. Scans from before the levels count with those of their depth.
- **All ports at any depth.** This replaces the rule of ADR-0035 that they need a deep scan: the consent matters, not the depth. `--all-ports` is short for `--check-level ports=all`, and both are stored as `all_ports`, so that the web page can show this consent and take it back. The next scan of the page keeps the other changes, but not the consent.
- **Topics are no check.** They are rows the agents work off, so they cost tokens, work with `--checks classic` too, and do not belong into `checks.json`.

The instructions of the agents stay bound to the depth. A quick scan with every level at its highest is not a deep scan.

## Alternatives Considered

### Alternative 1: One flag per value
- **Pros**: each has its own help text.
- **Cons**: six more flags, and again as many places that carry them to a scan.
- **Why not**: one table can check, store and show them all.

### Alternative 2: A fourth depth named `custom`
- **Pros**: the depth alone still says what ran.
- **Cons**: the agents need instructions for it, and it has no starting values.
- **Why not**: a preset with changes says both.

## Consequences

### Positive
- The web page shows and offers the values from the same table. A test compares its texts with it.
- Adding a level to a check needs no new option.

### Negative
- The depth alone no longer says what the checks did. `checks.json` names the levels.
- An older amberowl does not know the levels in a new `checks.json` and may compare TLS weaknesses that were measured differently.

### Risks
- `paths=long` in a quick scan can take 75 minutes. An agent that ends the scan earlier ends the search, and the result says how far it came.
