# ADR-0037: trivy and gitleaks are fixed checks for source code

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

With source code, agents were told to run trivy and gitleaks themselves. Whether they did, with which options and what they read of the output differed from scan to scan. Both tools obey files in the repository (`.trivyignore`, `trivy.yaml`, `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow`), so the code under test could decide what is found. The output of gitleaks contains the secrets.

## Decision

The checks of ADR-0029 look at every folder and repository given as a target, also when there is no website.

- **Offline.** The trivy database is part of the sandbox image, packed (about 155 MB instead of 2 GB). A scan with source code unpacks it and removes it afterwards. It has no fixed releases, so the build takes the one of the day and notes its state in `rules.json`. An image without it skips the check.
- **The repository has no say.** Settings come from amberowl. gitleaks gets the code through a link in a new folder, and the history through a new repository that has only the commits. The settings, attributes and replaced commits of the given one could hide a part of it, or run a command.
- **Only what is needed leaves the helper.** `source_probe.py` passes on rule, file, line and commit of a secret, and package, version and number of a known flaw. No value, no hash of it, no commit message, no login in an address.
- **Depth.** `quick` looks at the files, `standard` and `deep` also at the git history.
- **No finding.** An agent confirms whether the flawed part is used and whether a secret is real. It gets one line per package, the worst ones first, and the path of the full list.
- **Never clean by accident.** A file that names dependencies without a lock file is listed; a lock file further up counts only if that folder declares a workspace. No readable versions, an unreadable or shortened history or the end of the time make the result `partial` or `failed`.
- **Comparison.** A known flaw is `fixed` when trivy, with the same or a newer database, does not report it for the changed version. If only the database changed, nothing is compared. A secret that was removed is `gone`, never `fixed`: it works until somebody revokes it.
- **Packages are kept.** `components.json` holds them all, so that an old scan can be matched with a newer database later.

## Alternatives Considered

### Alternative 1: Load the database in each scan
- **Pros**: always the newest, smaller image.
- **Cons**: 155 MB per scan, needs a network, two scans on one day can differ.
- **Why not**: results have to be repeatable, and a scan loads nothing (ADR-0032).

### Alternative 2: The database unpacked in the image
- **Pros**: saves about seven seconds per scan with source code.
- **Cons**: 2 GB more for everybody.
- **Why not**: most scans do not need it.

### Alternative 3: Compare version numbers in amberowl
- **Pros**: independent of the database.
- **Cons**: every ecosystem orders versions differently, and one flaw can be fixed in several branches.
- **Why not**: trivy already does this.

## Consequences

### Positive
- Every scan of source code knows its flawed dependencies and possible secrets, without model costs.

### Negative
- Two images built on different days can have different databases. A re-test then compares less.
- `--fresh-rules` does not renew the database.
- Flaws published after the build of the image are not found.
- Scans limited to code changes run without fixed checks, as before.

### Risks
- trivy reads versions from lock files only. Copied code and packages without a lock file stay unknown.
- gitleaks knows patterns. A password without a typical form is not found.
