# ADR-0014: Model connections are tried in a child process and adopted once

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

The start page of `strix gui` lets the user enter a model, an API key and an API address after the GUI process has started, and tests them before the scan can begin. The SDKs behind LiteLLM keep keys, headers and endpoints in process-wide state. A test run in the GUI process could leave one provider's key or endpoint in place for the next test, and a key typed for one provider could reach a side model (deduplication or action approval) of another. A provider that does not answer must also not block the page.

## Decision

Each test of a model connection runs in a child process that gets only the candidate environment, and is killed after 180 seconds. The GUI process keeps the settings it started with until the user starts the scan. At start it takes over the checked connection once: it removes the managed variables and provider keys that the checked environment does not set, sets the checked values, and reloads the settings.

## Alternatives Considered

### Alternative 1: Test in the GUI process and reset the global state between tests
- **Pros**: No extra process and no start-up cost per test.
- **Cons**: Every SDK's process-wide state would have to be reset, and one missed value would send a key to the wrong endpoint. A call that hangs cannot be stopped from outside.
- **Why not**: The list of state to reset cannot be checked to be complete, and a mistake there sends a secret to another provider.

### Alternative 2: Write the config file, then restart the process
- **Pros**: The new process starts clean, the same way a shell start does.
- **Cons**: The key is saved before it has been tested. The page and its open tabs would have to reconnect, and the restart would have to keep the port and the access token.
- **Why not**: It writes an untested key to disk and makes the page depend on a restart.

## Consequences

### Positive
- A test changes nothing in the process that runs the scan.
- A key for one provider is never sent by a test for another provider, and a side model without its own key is refused when it would receive a new key for another provider.
- A test that hangs is stopped after the timeout, and the page shows why.
- The key is never sent back to the page.

### Negative
- Each test starts a Python process.
- The scan process uses the new connection only after the start, so a checked connection stays inactive until the user starts the scan.
- The take-over happens once. A different model needs a new `strix gui` run.

### Risks
- The take-over clears only the variables that the code knows (the connection and AWS names in `strix/interface/web/connection.py`) and names ending in `_API_KEY` or `_AUTH_TOKEN`, apart from the side-model keys. Other SDK variables set in the shell stay in effect.
- Until the scan starts, a typed key is held in the GUI process, and the page keeps it until a test has passed.
