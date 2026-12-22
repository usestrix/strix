# ADR-0024: The start page changes the working folder of the idle process

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

Scans are stored in and read from the folder amberowl works in (`amberowl_runs` and `strix_runs` there). Users want to pick that folder on the start page of `amberowl gui`, before a scan starts. The tested model, the form, the token and the port must stay as they are when the folder changes.

## Decision

When a folder is chosen on the start page, the idle process changes its working directory with `os.chdir`. It does not restart in the other folder. Everything that the process kept from startup is stored as an absolute path, so it keeps its meaning after the change.

## Alternatives Considered

### Alternative 1: Restart amberowl in the chosen folder
- **Pros**: Every value is read again from the new folder, so no path can keep the old one.
- **Cons**: The tested model, the form, the token and the port would be lost or must be passed on. The page would reconnect to a new link.
- **Why not**: The start page is meant to keep its state while the folder changes.

### Alternative 2: Pass the folder through every function
- **Pros**: No process-wide state changes; each call names its folder.
- **Cons**: Every function that reads or writes a run, a setting or a path needs a new parameter. A missed call would still use the old folder without any error.
- **Why not**: Too many call sites change for one setting, and a missed one would be silent.

## Consequences

### Positive
- The tested model, the form, the token and the port stay as they are.
- The page, the Scans list and new scans use the same folder without a restart.

### Negative
- Any value kept from startup must be an absolute path. Relative paths would be read from the new folder. amberowl stores `--config`, `--mcp-config`, `--skills-dir`, the environment variables of the last two and secret files as absolute paths for this reason.
- Another tab can change the folder. A start therefore names the folder that its page showed, and is refused if amberowl works in another one by then.

### Risks
- A new relative path kept from startup would silently point to another folder after a change. Review new startup values for this.
- If the folder is removed while the process runs, its working directory is gone. The page reports it and refuses to start a scan until another folder is chosen.
