# ADR-0049: The documents are amberowl's own and name Strix only as the origin

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

amberowl will leave the GitHub fork network and stand on its own. Its README still repeated the README of Strix with offers and community links, the documentation called the program Strix, and the logos of Strix were in the repository. The Apache License does not grant the right to use a name or logo beyond describing the origin (section 6), and it asks for a notice in every changed file (section 4b). 55 changed files had none.

## Decision

- README, documentation and the skills for coding agents call the program amberowl. Strix is named where the origin is described: "Based on Strix", the copyright lines and NOTICE. The thanks from the README of Strix stay, word for word.
- The logos and screenshots of Strix, its installer, its workflow for binaries, its image recipe with Nmap, and the skill for its cloud service are removed. The three skills with Strix in their name are renamed.
- Every changed file of Strix carries the notice: in documents and skills with settings at the top it is a comment in those settings, which no agent sees. The build writes it into the pages. Files that cannot carry a comment are listed in NOTICE. `scripts/file_notices.py --check` finds missing ones.
- The package `strix`, the command `strix`, the `STRIX_*` variables and `~/.strix` stay ([ADR-0012](0012-fork-named-amberowl.md)).

## Alternatives Considered

### Alternative 1: Keep the README of Strix below amberowl's own
- **Pros**: syncs with upstream merge cleanly.
- **Cons**: offers of another company on amberowl's page; readers can take the two for one project.
- **Why not**: the license asks for notices, not for the README.

### Alternative 2: Only name the changed files in NOTICE
- **Pros**: no change in 55 files.
- **Cons**: the license asks for the notice in the files themselves.
- **Why not**: a comment costs nothing.

## Consequences

### Positive
- A copy of a single file shows where it comes from.

### Negative
- A sync with upstream conflicts in the documents and brings the removed files back as conflicts; keep amberowl's side.
- Coding agents that installed the old skills keep them under the old names.

### Risks
- `strix/tools/proxy/backend.py` contains code from Strix but is only named in NOTICE: its content is part of the sandbox image, and a comment would make every user build the image again. Add the comment with the next version of the image.
