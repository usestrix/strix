# ADR-0013: The local web GUI shares the TUI's scan session

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

Users who run a scan in a terminal want the same controls in a browser: scan state, agents, findings, approvals, stop. The TUI already has all of this in `ScanSession` (the scan, its state and its controller) and speaks protocol v3 to its Go front end. A browser GUI must not create a second copy of the scan or a second way to control it. It also runs next to the scanned application, which may serve pages on another port of the same machine.

## Decision

`strix gui` runs the scan in its own process as a `WebRuntime` built on `ScanSession`, with the same controller and protocol v3 as the TUI. An aiohttp server listens on 127.0.0.1 only. The access token travels in the URL fragment and as the first WebSocket message, and the page holds no cookies. Responses carry a strict Content-Security-Policy, and the server checks the Host and Origin headers. Tabs may only send commands on an allow list. The event log is not sent yet.

## Alternatives Considered

### Alternative 1: Extend `strix view`
- **Pros**: The viewer already serves a page for a run and needs no new server.
- **Cons**: It reads files from the run directory rather than the live scan, signs in with a cookie, and sends feedback and reports through the Strix relay.
- **Why not**: A live GUI needs the scan's controller, and a cookie is sent to every port of the host. The relay path would also bring a Strix service into a local scan.

### Alternative 2: A separate server process
- **Pros**: A crash in the GUI cannot touch the scan.
- **Cons**: The live state sits in memory in the scan process, so a second process needs its own channel and its own lifecycle, which must end with the scan.
- **Why not**: The TUI already shows that one in-process controller is enough, and a second process adds a channel to keep in sync.

### Alternative 3: Cookies for the session
- **Pros**: Standard, and the token leaves the address bar after sign-in.
- **Cons**: Browsers send a cookie to every port of a host, so the scanned application could read it, and another port could set one.
- **Why not**: The scanned application may run on the same host.

## Consequences

### Positive
- The TUI and the GUI show the same scan state and use the same commands, with one place to fix behaviour.
- The page is static files with no build step.

### Negative
- The GUI does not show the event log, has no start form and does not send messages to agents, so the TUI is still needed for those. The event log is left out because projecting its 5,000 events held the scan's loop for about 1.8 s, and every new tab would repeat that.
- Each command is handled by the same controller code as the TUI, so GUI changes can affect the TUI too.

### Risks
- The link is the only credential. Anyone who has it can steer and stop the scan while it runs.
- On Linux the opened link can appear in the process list, so other local users may see it.
- Another local process can hold the eight slots for connections that have not signed in yet, so a new tab is refused until they time out. Tabs that are already open keep working.
