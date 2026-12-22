# ADR-0023: The installed package is named amberowl

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

ADR-0012 kept the `strix-agent` distribution name, so pipx, uv and pip showed the upstream name for this fork. Users saw the upstream package in their tools and could not tell which install was which. The import package `strix`, the `strix` command, `STRIX_*` variables and `~/.strix` are used by scripts and by the code base, so they stay as they are.

## Decision

The distribution is named `amberowl` in `pyproject.toml`, so pipx, uv and pip show `amberowl`. The import package `strix`, the `strix` command, `STRIX_*` variables and `~/.strix` keep their names. This supersedes only the package-name part of ADR-0012.

## Alternatives Considered

### Alternative 1: Keep `strix-agent` as the distribution name
- **Pros**: No reinstall for existing users; no change to `pyproject.toml` or `uv.lock`.
- **Cons**: The fork is listed under the upstream name in every tool.
- **Why not**: The name is the one thing users see when they install, update or remove the fork.

### Alternative 2: Rename the import package as well
- **Pros**: One name everywhere.
- **Cons**: Breaks imports, scripts and the code base; every upstream sync conflicts in many files.
- **Why not**: The package name can change without touching the import package.

## Consequences

### Positive
- pipx, uv and pip show the fork's own name.
- The `strix` command, `STRIX_*` variables and existing run folders keep working.

### Negative
- pipx installs `amberowl` beside an existing `strix-agent` environment and moves the commands over. The old environment stays unused until it is removed; `amberowl doctor` shows the command.
- uv tool must uninstall `strix-agent` first, and pip must uninstall it first, because both packages own the same files. In the other order the command is removed.
- A pipx update from before 1.39.1 may print the old version number once.

### Risks
- When upstream is merged, `pyproject.toml` and `uv.lock` can conflict in one line each: the project name in `pyproject.toml` and the project's own entry in `uv.lock`. Resolve it by keeping `amberowl`.
