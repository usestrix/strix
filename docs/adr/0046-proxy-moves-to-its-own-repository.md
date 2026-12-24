# ADR-0046: The proxy moves to its own repository, named owlpellet

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

**Note (2026-12-24)**: steps (b) and (c) are done. amberowl uses [owlpellet](https://github.com/jakobkretz/owlpellet) v0.1.0. `containers/Dockerfile.fork` takes the program and the Python package for the sandbox from the same Go module, `pyproject.toml` names the same version for the host, and a test compares the two. The setting `STRIX_PROXY_UPSTREAM` is now `OWLPELLET_UPSTREAM`, and `OWLPELLET_HISTORY` in the image names the history. Sandbox scripts import `owlpellet` instead of `proxy_api`, and the benchmark of the proxy is in owlpellet.

## Context

The recording proxy, its SQLite history and its search language are useful without amberowl. The Go part is about 2,950 lines without tests. The Python part that would move, the search modules, is about 2,200 lines. `strix/tools/proxy/message.py` was tied to amberowl's secret vault, so the proxy code could not be used without it.

## Decision

The proxy becomes its own project, named owlpellet. An owl pellet holds what the owl ate, intact, and is taken apart to see it. The move comes in steps:

- (a) The proxy is decoupled from amberowl's secret vault and renamed in place. The command is `owlpellet`, and the code stays in `containers/proxy`.
- (b) A new repository holds the Go code, the Python search modules and their tests, with the git history kept. It is under Apache-2.0. The settings `STRIX_PROXY_UPSTREAM` and the default history path are still amberowl's, and become settings of owlpellet in this step.
- (c) amberowl uses a fixed version of owlpellet. The old copy is deleted only after the live test passes.
- (d) Porting the search to Go is a possible later step. It is not part of the move.

The agent tools (`tools.py`), `sandbox_backend.py` and `replay_transport.py` stay in amberowl.

## Alternatives Considered

### Alternative 1: Keep the proxy in amberowl
- **Pros**: a schema change is one change in one repository.
- **Cons**: the proxy cannot be used alone.
- **Why not**: being usable alone is the goal of the move.

### Alternative 2: Port the search to Go during the move
- **Pros**: one program, with one language.
- **Cons**: a fault caused by the move and a fault caused by the port would be hard to tell apart.
- **Why not**: the move is done first, and the port can follow later as step (d).

## Consequences

### Positive
- The proxy can be used without amberowl.

### Negative
- A schema change needs a release of owlpellet and a version update in amberowl.
- Until steps (b) and (c) are done, the code is in amberowl, and the proxy cannot be used alone.

### Risks
- The settings of step (b) must be moved correctly, or amberowl and owlpellet will disagree about the upstream and the history path.
