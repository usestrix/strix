# ADR-0012: The fork is named amberowl, internal names stay Strix

**Date**: 2026-12-21
**Status**: accepted
**Deciders**: fork maintainer

## Context

The fork was published as `strix-fork`. It has its own releases, sandbox image and reports, and the upstream license grants no right to the Strix name beyond describing where the work comes from. A name of its own makes clear that this is not the upstream project. Upstream changes are still merged regularly, so every renamed file or identifier is a possible merge conflict.

## Decision

The project, its repository and its banner are named `amberowl`, always in lower case, and the package installs an `amberowl` command. The `strix` command, the Python package, the `strix-agent` distribution, `STRIX_*` variables, `strix_runs/`, the sandbox image and the `fork-v` tags keep their names.

**Note (1.39.1)**: the package-name part of this decision is superseded by [ADR-0023](0023-installed-package-named-amberowl.md); the installed package is now `amberowl`.

## Alternatives Considered

### Alternative 1: Rename everything, including the package and variables
- **Pros**: One name everywhere.
- **Cons**: Conflicts in nearly every upstream sync; breaks existing installs, scripts and CI jobs.
- **Why not**: The cost returns with every sync and users gain little.

### Alternative 2: Keep `strix-fork`
- **Pros**: No work, no redirects.
- **Cons**: Reads like an official Strix variant and is hard to tell apart from other forks.
- **Why not**: The name says nothing about the project and leans on a name that belongs to someone else.

## Consequences

### Positive
- The project is recognisable on its own, and the README and NOTICE still credit Strix.
- Existing commands, scripts and scan results keep working.

### Negative
- Two names appear side by side: `amberowl` for the project, `strix` in code and configuration.
- Existing installs need one reinstall before the `amberowl` command appears.

### Risks
- Older installs look for updates under the previous repository address and depend on GitHub's redirect. No repository may be created under the old name, because that would end the redirect.
