# ADR-0028: No native window for now, the web GUI is the only graphical interface

**Date**: 2026-12-23
**Status**: accepted
**Deciders**: fork maintainer

## Context

Since 1.44.0 amberowl had two graphical interfaces: the web GUI and a native window (`amberowl app`, [ADR-0025](0025-native-window-with-qt-quick.md)). Every view had to be written twice, in React and in QML, and the window had only part of what the page has. It needed Qt, system libraries on Linux and special handling on WSL. The page already works on every system that has a browser.

## Decision

The native window, its `app` extra and its tests are removed in 1.47.0. The web GUI is the only graphical interface. The first start after an update removes the Qt packages from an environment that pipx or uv made for amberowl. The last version with the window is the release `fork-v1.46.0`.

What came with the window and helps the page stays: the start check of the server, the declared commands and fields, and the texts in one file (now `strix/interface/viewer/frontend/gui/texts.json`).

## Alternatives Considered

### Alternative 1: Keep the window as it is, without new features
- **Pros**: nothing to remove.
- **Cons**: it falls further behind the page; Qt updates and four systems still need tests.
- **Why not**: an interface with half of the features is confusing, and it still costs work.

### Alternative 2: Leave the Qt packages where they are
- **Pros**: no code for the removal.
- **Cons**: pipx installs an update over the old packages, so hundreds of megabytes stay unused.
- **Why not**: only the program knows that they are no longer needed.

## Consequences

### Positive
- A feature is built and tested once.
- A smaller installation, and no system libraries for a window.

### Negative
- No window of its own; the scan is a tab of the browser.

### Risks
- An environment that was not made for amberowl can need Qt for something else. There, and when another installed package requires Qt, nothing is removed.
