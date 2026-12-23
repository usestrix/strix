# ADR-0025: The app is a native window with Qt Quick, in a process of its own

**Date**: 2026-12-23
**Status**: superseded by [ADR-0028](0028-no-native-window-for-now.md)
**Deciders**: fork maintainer

## Context

amberowl has a web GUI and should also have a real app on macOS, Linux, Windows and WSL. It must look like the web GUI. A scan can take hours, so a problem of the window must not end it. Text of the scanned target reaches the window and must not be able to load or run anything.

## Decision

`amberowl app` shows a window made with Qt Quick (PySide6-Essentials, without a browser engine). The window is a separate process, `python -m strix.app`, and a client of the web GUI's server: it uses the same WebSocket, token and commands as a tab. Qt is an optional dependency, the `app` extra. The views are written twice, once in React and once in QML. Every GUI feature lands in both, in the same pull request.

## Alternatives Considered

### Alternative 1: A window around the web page (pywebview, Electron, Tauri)
- **Pros**: One set of views.
- **Cons**: On Linux and WSL, the web view depends on packages of the system that are often missing. Electron ships a whole browser. Tauri needs a build and a signature per platform.
- **Why not**: It is still a web page, and it is weakest where an app is wanted most.

### Alternative 2: One native app per platform
- **Pros**: The best fit for each system.
- **Cons**: Three more languages and code bases.
- **Why not**: Too much work to keep equal.

### Alternative 3: The window in the process of the scan
- **Pros**: No second process, no connection.
- **Cons**: Qt aborts the whole process when a system library or the graphics driver fails.
- **Why not**: The scan would end with it.

## Consequences

### Positive
- One window for all four platforms, installed and updated with pipx.
- If the window crashes, the scan goes on, and the terminal says where to follow it in the browser.
- The server has one protocol and one set of checks for the browser and the window.

### Negative
- Two sets of views. Tests compare the wording, status texts and colours.
- Qt takes a few hundred megabytes on the disk. This is why it is optional.
- On Linux, some system libraries may be missing. `amberowl doctor` opens the window as a test and names them.

### Risks
- A `Text` element of Qt reads markup by default and could load an image named by the target. Only `PlainText.qml` may use it, a test checks this, and Qt gets a proxy that cannot exist, so nothing leaves the computer even then.
- The token must not reach other programs of the computer. It goes through the pipe to the window process, not through its arguments or environment.
