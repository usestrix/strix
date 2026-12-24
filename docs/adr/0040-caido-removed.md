# ADR-0040: Caido is removed

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

**Note (2026-12-24)**: the calls of the proxy tools no longer start Python once each. `proxy_api.py serve` answers many calls over one stream ([ADR-0044](0044-open-channel-and-search-index.md)). The sentences in Decision, Alternative 2 and Consequences that describe one process per call describe the state when this record was written.

## Context

Caido's terms do not allow the caido-cli to be passed on (ADR-0031). ADR-0033 therefore replaces it in steps: ADR-0034 gives amberowl its own search language, and ADR-0039 has amberowl's own recording proxy, written in Go, record the traffic. The sandbox image is still built from the upstream image, which contains the Caido CLI in its lower layers, so the local build cannot be published (ADR-0031).

## Decision

Caido is removed completely. The proxy tools search and replay through `SandboxBackend` (`strix/tools/proxy/sandbox_backend.py`), which runs `proxy_api.py` in the sandbox once for each call. The Caido backend, its GraphQL client, the code that started Caido in the sandbox, and the HTTPQL filter are deleted. `containers/Dockerfile.fork` removes the Caido program and its Python module from the image, and `containers/fork-check.sh` fails the build if one is still there.

## Alternatives Considered

### Alternative 1: A published port with a token
- **Pros**: a call does not start Python in the sandbox, and the history could be read directly from the host.
- **Cons**: a port that the host can reach is a way in for other programs on the computer, and the token has to be stored and sent with each call. The sandbox's browser loads pages from the targets, and a password on a port would be one more thing such a page could try.
- **Why not**: the proxy needs no port and no password. `sandbox_backend.py` says so for the same reason.

### Alternative 2: A long-running service in the sandbox
- **Pros**: no Python start for each call.
- **Cons**: the service has to be kept alive and restarted, and it needs its own way to end a call that hangs and to keep concurrent calls apart.
- **Why not**: with one process per call, a call that hangs is ended with its process, and calls do not wait for each other.

### Alternative 3: Keep both backends
- **Pros**: scripts that use `httpql_filter` or `caido_api` keep working, and there is a way back.
- **Cons**: the Caido program stays in the image, and the Caido code and its tests stay in the repository. Both recorders have to be kept in step.
- **Why not**: the licence problem stays as long as the program is in the image.

## Consequences

### Positive
- amberowl no longer depends on a program whose terms do not allow passing it on, in its own code or in the tools it gives the agents.
- There is one recording path and one search language.
- No port connects the host and the proxy, and no other program on the computer can reach the history.

### Negative
- Request ids are numbers in the history of one scan. Ids from earlier runs, recorded with Caido, are not in the new history.
- A user of `httpql_filter` or `caido_api` in their own scripts has to change them. The filter goes in the `search` argument and uses the new language. The module is `proxy_api`, and its functions are plain functions, not `async`.
- The local image is still built from the upstream image, so its lower layers contain the Caido CLI. The build removes the program from the files of the image, but not from the lower layers. The image must not be published.
- Each call to the history or to a replay starts Python in the sandbox, and that start is part of each call.

### Risks
- A fault in the new proxy or in the search language affects every scan. `tests/test_proxy_end_to_end.py` runs the real proxy and the real modules on every change, and `tests/test_sandbox_live.py` runs them in the real image in the workflow that builds it.
