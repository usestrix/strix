# ADR-0015: Operator notes live outside the run folder and reports download through a ticket

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

The web GUI lets the operator set a status (Open, Confirmed, False positive, Fixed) and write a private note for each finding, and one note for the whole scan. The operator may also include these in a downloaded report. Agents and the model must never read them, and a scan can mount a source tree into the sandbox. A run folder can sit inside that tree, so notes stored there could reach the sandbox. The report download must also work in a plain browser navigation, which cannot send the access token that the rest of the page uses.

## Decision

Notes and statuses are stored in `~/.strix/reviews/<hash>.json`, with owner-only permissions. The file name is a hash of the run folder path and the run's start time, so moving the run folder hides its notes, and a new run that reuses a name starts empty. Only the operator's own actions write these notes. Agents and the model never receive them unless the operator copies a note into a message. A note is included in a report only when the operator ticks the box for it at download time, and it is redacted with the same rules as the report text.

A report is built in memory when the operator asks for it. The server keeps only the latest one, and serves it at `/report/<ticket>`, where the ticket is a random 32-byte value. The ticket expires after five minutes. The download is sent as `application/octet-stream` with an attachment header, so the browser never shows an HTML report inside the GUI origin. Nothing stays on disk: only a Word report passes through a temporary folder, which is deleted at once.

## Alternatives Considered

### Alternative 1: A state file in the run folder
- **Pros**: The notes travel with the run, and `strix report` can read them without any path lookup.
- **Cons**: The run folder can sit in a source tree that the sandbox mounts, so an agent could read the notes and the operator could commit them by accident.
- **Why not**: The notes are private to the operator, and a run folder cannot keep them away from the sandbox.

### Alternative 2: The page fetches the report with the access token
- **Pros**: One credential for every request, and no ticket to manage.
- **Cons**: The token would go with each download request, and the page would hold the whole file in memory before saving it. The link itself would then carry the full credential for the GUI.
- **Why not**: A ticket that expires and only reaches one file limits what a leaked link can do.

### Alternative 3: The page uploads its notes or the finished file
- **Pros**: The server would not need to keep notes or reports, and the page would control the content.
- **Cons**: Notes would make a round trip through the page for every export, and an upload endpoint would accept data from the browser that the server has not checked. A file uploaded back would also need its own storage.
- **Why not**: The server already holds the notes and the run. Accepting uploads adds an input path that the server would have to validate.

## Consequences

### Positive
- Notes never sit in a directory the sandbox can read.
- A report download needs no token in the URL and works with the browser's own save dialog.
- A leaked download link works for five minutes and for one file.
- Showing findings, notes and exporting use no model tokens.

### Negative
- Notes are tied to the machine and user that wrote them. Copying a run folder to another machine does not copy its notes.
- Moving a run folder hides its notes until it is moved back. Nothing warns about this.
- The latest report stays in memory until it expires, so a second export replaces the first one at once.

### Risks
- Anyone who can read the operator's home directory can read the notes. The file mode limits access to the owner, but it does not protect against other software running as the same user.
- A ticket in the address bar is visible to anyone who sees the screen or the browser history until it expires.
- If the scan is stopped and the GUI closes, the report in memory is lost. Export again after a restart.
