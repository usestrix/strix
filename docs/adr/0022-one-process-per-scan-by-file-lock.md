# ADR-0022: One process per scan through an operating system file lock

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

A scan keeps its state in its run folder: the run record, the agent state and the agent sessions. Two amberowl processes that run the same scan would write the same files and mix up each other's agents.

## Decision

A process that starts a scan takes an exclusive, non-blocking lock on `.state/in-use.lock` in the scan's run folder. The lock is taken when a new scan is saved and when a scan is resumed or continued. A second process that asks for the same scan is refused with a message that the scan runs in another amberowl. The operating system frees the lock when its process ends, so a crash does not leave a scan locked. A file system that offers no locks logs a warning and the scan still runs.

## Alternatives Considered

### Alternative 1: A pid file
- **Pros**: Easy to read by hand.
- **Cons**: A file left by a crash names a process that may have another name, or a new process may get the same number.
- **Why not**: The check can refuse a scan that nothing runs, or pass one that is running.

### Alternative 2: A status field in the run record
- **Pros**: No extra file.
- **Cons**: Two processes can read the field at the same time and both write it.
- **Why not**: The check is not atomic.

### Alternative 3: A lock file that is created and deleted
- **Pros**: Works on every file system.
- **Cons**: A crash leaves the file behind, and a person has to remove it.
- **Why not**: A stale lock would block the scan until someone deletes it.

## Consequences

### Positive
- A scan runs in one process at a time, in every interface, including `--resume`.
- A crash never leaves a scan locked.

### Negative
- A file system without locks, such as some network drives, does not refuse a second process.
- The lock is held while the process runs the scan, so another amberowl cannot run it until that process ends or releases the scan.

### Risks
- The lock is per run folder. Copies of a folder are not locked against each other.
