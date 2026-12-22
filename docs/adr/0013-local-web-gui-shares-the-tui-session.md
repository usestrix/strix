# ADR-0013: The local web GUI shares the TUI's scan session

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

Users who run a scan in a terminal want the same controls in a browser: scan state, agents, activity, findings, approvals, chat with agents, stop. The TUI already has all of this in `ScanSession` (the scan, its state and its controller) and speaks protocol v3 to its Go front end. A browser GUI must not create a second copy of the scan or a second way to control it. It also runs next to the scanned application, which may serve pages on another port of the same machine.

## Decision

`strix gui` runs the scan in its own process as a `WebRuntime` built on `ScanSession`, with the same controller and protocol v3 as the TUI. An aiohttp server listens on 127.0.0.1 only. The access token travels in the URL fragment and as the first WebSocket message, and the page holds no cookies. Responses carry a strict Content-Security-Policy, and the server checks the Host and Origin headers. Tabs may only send commands on an allow list: send a message to an agent, stop an agent, decide an approval, and quit. The setup commands of the start page (test the model, sign in to AWS SSO or ChatGPT, cancel, start the scan) are on the list too, but they exist only before the scan starts and are refused afterwards. Two commands sit outside the list: saving the operator's own status and notes, and building a report. They never reach an agent, and a report is downloaded through a separate short-lived link, as described in [ADR-0015](0015-operator-notes-live-outside-the-run-folder.md).

The page is a React app in `strix/interface/viewer/frontend/gui`, built by `make viewer` into static files (the page, its script and styles, and the tab icon) that are committed. It shares the viewer's tool renderers but none of the viewer's network code. A new tab receives state, then the agents, findings and notes, and then the event log, newest first, in pieces of about 8 ms, so neither the scan nor an approval waits for the page.

Approval cards name the kind of risk and offer replies. A refusal can carry a note of up to 500 characters, and the agent reads it with the refusal. The reply texts ("Block and suggest" and the quick replies in the chat) are fixed texts in the page and never come from the agent, because the scanned target could plant a command in agent output.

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

### Alternative 4: Agent-supplied reply suggestions
- **Pros**: Replies could fit the exact moment, written by the model that knows the situation.
- **Cons**: The scanned target can plant text that the agent then repeats, so a suggested reply or approval note could carry a command into the page.
- **Why not**: Replies come from fixed texts in the page, so target content never becomes a button or a message the page offers.

## Consequences

### Positive
- The TUI and the GUI show the same scan state and use the same commands, with one place to fix behaviour.
- Running the page needs no build step. The built files are committed, and CI checks that they match the source.

### Negative
- The start page exists only before the scan starts, so a running scan cannot be reconfigured from the GUI. Its model test and key handling are described in [ADR-0014](0014-model-connection-tried-in-a-child-process.md).
- The event log is sent in small pieces after the rest of the state, because sending all of it at once would hold the scan's loop for too long. Every new tab receives its own copy.
- Each command is handled by the same controller code as the TUI, so GUI changes can affect the TUI too. The approval note is one such case: the TUI accepts it as well.

### Risks
- The link is the only credential. Anyone who has it can steer and stop the scan while it runs.
- On Linux the opened link can appear in the process list, so other local users may see it.
- Another local process can hold the eight slots for connections that have not signed in yet, so a new tab is refused until they time out. Tabs that are already open keep working.
