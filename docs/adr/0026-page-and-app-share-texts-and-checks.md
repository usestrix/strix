# ADR-0026: Page and app share texts and checks, a test finds what one of them lacks

**Date**: 2026-12-23
**Status**: accepted for the page and the server; the part about the app is superseded by [ADR-0028](0028-no-native-window-for-now.md)
**Deciders**: maintainer of the fork

## Context

The web GUI (React) and the app (Qt Quick, [ADR-0025](0025-native-window-with-qt-quick.md)) are two views of the same scan, and each is written by hand. Texts of the approval card, the notes to block with and the rules of the start page existed in TypeScript and partly again in Python. A difference in these texts is more than cosmetic: a note to block with is an instruction to the agent. Tests compared some of them by reading the TypeScript source, which grows with every feature.

## Decision

- Texts that both show are in one file, `strix/app/texts.json`. The page is built from it, the app reads it at start.
- The server answers `setup.check`: what is still missing before a scan can start. Both views only show the answer. Values of passwords and secrets are not part of the question, only whether there is one. The launch still checks everything itself.
- The server declares its commands, collections and launch fields once (`COMMANDS`, `COLLECTIONS`, `LAUNCH_FIELDS`, `CONTINUE_FIELDS`) and refuses others. `tests/test_app_parity.py` compares the page and the app with them. What the app does not have yet is listed there in `NOT_YET_IN_APP`; the test also fails when a listed command is already used.

## Alternatives Considered

### Alternative 1: The server sends the texts
- **Pros**: one source at run time, no build step for a changed text.
- **Cons**: larger protocol, and both views need the texts before and after there is a connection.
- **Why not**: the texts belong to a version of the program, not to a scan.

### Alternative 2: Keep the rules in both views and compare them in tests
- **Pros**: no request while typing.
- **Cons**: the rules of the start page would exist three times: page, app and server.
- **Why not**: a test can compare texts, but hardly logic in two languages.

## Consequences

### Positive
- A changed text or rule reaches both views, a forgotten feature fails the tests.
- A start with a field the server does not know is refused instead of running without the option.

### Negative
- After a change of `texts.json` the page has to be built again. A test notices when it was forgotten.
- The start page asks the server after a change, with a delay of 80 ms.

### Risks
- An answer can be older than the last key press. The page asks again when the start button is pressed, and the launch checks the values.
