# ADR-0018: Each following scan runs in a fresh process

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

`strix gui` runs one scan per process. A scan leaves secrets in the vault, provider SDK state and module-level tool state behind. The page's "New scan" button sets up another scan behind the same link, so the next scan must not inherit anything of the last one.

## Decision

The first process runs the first scan itself, as before. When that scan is closed, the process keeps the port and starts a child process (`strix gui --worker`) for each following scan. The token, the environment and the listening socket reach the child through its standard input, and the child returns the environment from before its scan, with the model chosen on the page but without what the engine wrote into it, so the chosen model carries over. When the standard input reaches end of file, the first process is gone and the child stops its scan.

## Alternatives Considered

### Alternative 1: Reset the state inside one process
- **Pros**: No new process, and the port and the page stay as they are.
- **Cons**: The vault, provider SDK state and module-level tool state would have to be cleared one by one. A forgotten one leaks a secret or a finding into the next scan.
- **Why not**: Nothing forces a reset to be complete, and a leak would not be visible.

### Alternative 2: Replace the process with `exec`
- **Pros**: A fresh process without a supervisor.
- **Cons**: It does not work on Windows, where the shell takes the terminal back when the process is replaced.
- **Why not**: The web GUI must work on Windows too.

### Alternative 3: A supervisor for the first scan as well
- **Pros**: Every scan runs the same way.
- **Cons**: The normal path changes, and the first scan gains nothing from it.
- **Why not**: The change would cost the usual path without a benefit.

## Consequences

### Positive
- A scan leaves nothing in memory for the next one.
- The page reconnects to the same link and token.

### Negative
- A process waits for the whole time the GUI is open after the first scan is closed.
- The first process must stay until someone quits; if it is killed, the scan stops.

### Risks
- A child that fails to start leaves the page without a scan until the operator restarts `strix gui`.
