# ADR-0042: The version moves to a file of its own name

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

The word "fork" is to disappear from the names of amberowl. The version was kept in `strix/fork_version.py`, and every installed version reads the line `FORK_VERSION = "..."` of exactly this file on `main` to learn of updates. Renaming the file would have cut off all of them without a word.

## Decision

The version is kept as `VERSION` in `strix/amberowl_version.py`, and everything reads it there: the program, the update check and the release workflow. `strix/fork_version.py` stays as a copy with only the old line, for installations of 1.49.0 and older. A test fails if the two differ.

The copy can be deleted at any time without a change to the program, together with its test `test_installations_up_to_1_49_0_still_hear_of_updates`. From then on installations that were never updated past 1.49.0 cannot find updates and have to be installed again by hand.

## Alternatives Considered

### Alternative 1: Let the old file import the new one
- **Pros**: only one place to change for a release.
- **Cons**: old installations do not run the file, they search its text for the line with the number.
- **Why not**: they would find nothing.

### Alternative 2: Read the version from the GitHub releases
- **Pros**: no file at all.
- **Cons**: the tag names are to change too, and the API without a login has a limit per address.
- **Why not**: it moves the same problem to another name.

## Consequences

### Positive
- The old file can go once enough time has passed, and nothing has to be planned for it.

### Negative
- A release has to change two lines until then. The test reminds of it.
