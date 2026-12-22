# ADR-0019: Scans are stored in amberowl_runs

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

Scans were stored in `strix_runs/<run-name>`, the upstream name. ADR-0012 kept internal names as Strix, because renaming code and identifiers costs a merge conflict at every upstream sync. The scan folder is different: users see it, open it, pass it to `--retest`, `report` and `view`, and copy it into their own tools. Keeping the upstream name there makes the fork look like upstream Strix in the place where its results are.

## Decision

New scans are stored in `./amberowl_runs/<run-name>`. Scans already in `./strix_runs` stay there. They still work with `--resume`, `--retest`, `view`, `report` and the listings, because the path is looked up in both folders and a run in the new folder wins when the names match. Only the new folder is created. When it is created, amberowl writes a `.gitignore` with `*` into it, so git does not track the scans. Cloud source uploads skip both folders.

## Alternatives Considered

### Alternative 1: Keep `strix_runs`
- **Pros**: No change for users, scripts or CI.
- **Cons**: The results still carry the upstream name, and nothing keeps findings out of a project's git history.
- **Why not**: The gain of a clear name and the git protection outweigh one path change.

### Alternative 2: Move old scans into the new folder automatically
- **Pros**: One folder only.
- **Cons**: Run records store absolute paths, so moved runs would point to missing files.
- **Why not**: It breaks stored paths and open runs for no gain that the lookup in both folders does not already give.

### Alternative 3: Make the folder configurable
- **Pros**: Each user or team picks the name.
- **Cons**: Every tool, report and document would have to read the setting, and a wrong setting would hide scans.
- **Why not**: The name should be the same for everyone, and the lookup of old runs already covers existing scans.

## Consequences

### Positive
- The folder carries the fork's name, and new scans stay out of git without any setup.
- Existing scans and their paths keep working without a move.

### Negative
- Scripts and CI steps that read `strix_runs/` need the new path, or they must read both folders.
- Two folders exist side by side until old scans are moved by hand.

### Risks
- Upstream docs and skills keep the name `strix_runs/` because they install upstream Strix, which still writes there. Users who mix the two installs will see scans in both folders.
