# ADR-0045: Releases are tagged amberowl-v

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

The project is called amberowl since [ADR-0012](0012-fork-named-amberowl.md), but its releases are still tagged `fork-v<version>` ([ADR-0011](0011-fork-releases-tagged-fork-v.md)).

## Decision

From 1.50.0 on, releases are tagged `amberowl-v<version>`. The existing `fork-v` tags and releases stay as they are. `scripts/fork-release.sh` compares the versions of both kinds of tags without their prefix, because sorted by name every `amberowl-v` tag would come before every `fork-v` tag. The ruleset that keeps tags from being moved or deleted covers both.

## Alternatives Considered

### Alternative 1: Rename the old tags as well
- **Pros**: one name for all releases.
- **Cons**: installations pinned to a `fork-v` tag could no longer be installed again.
- **Why not**: a published tag must not disappear.

### Alternative 2: Use `v<version>`
- **Pros**: the usual style.
- **Cons**: starts upstream's binary build and mixes with upstream's version numbers, see ADR-0011.
- **Why not**: the same reasons as in ADR-0011.

## Consequences

### Positive
- The tag, the title of the release and the program have the same name.

### Negative
- The releases page shows two kinds of tags.

### Risks
- `amberowl --update` reads the version from `main`, not from the tags, so installations of any age still hear of new versions.
