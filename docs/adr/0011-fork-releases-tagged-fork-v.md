# ADR-0011: Fork versions are published as fork-v releases

**Date**: 2026-12-21
**Status**: accepted; the tag name is superseded by [ADR-0045](0045-releases-tagged-amberowl-v.md)
**Deciders**: fork maintainer

> The version file is now `strix/amberowl_version.py` with `VERSION`, see [ADR-0042](0042-the-version-file-can-be-renamed.md).

## Context

The fork has its own version number in `strix/fork_version.py`, and `strix --update` follows `main`. Users who want a known state had no named point to install: they had to pick a commit by hand. Upstream publishes `v*` tags, and its binary workflow `build-release.yml` runs on those tags, so a fork tag with the same prefix would start upstream's build and could clash with upstream version numbers.

## Decision

A push to `main` that changes `strix/fork_version.py` makes GitHub Actions (`.github/workflows/fork-release.yml`, script `scripts/fork-release.sh`) create the release `fork-v<FORK_VERSION>` at that commit. The release is source only, with notes generated from the pull requests since the previous `fork-v` release. A repository ruleset blocks moving, overwriting or deleting `fork-v*` tags. The script refuses a version older than the newest `fork-v` release and skips a version that is already released.

## Alternatives Considered

### Alternative 1: Use `v*` tags
- **Pros**: the usual tag style, and nothing new to explain.
- **Cons**: upstream's `build-release.yml` runs on `v*` and would build binaries of the fork as if they were upstream releases.
- **Why not**: it mixes fork and upstream version numbers and runs a build that does not fit a source-only fork.

### Alternative 2: Create releases by hand
- **Pros**: the maintainer chooses the notes and the moment.
- **Cons**: easy to forget, and the release can drift from the version on `main`.
- **Why not**: the bump in `fork_version.py` already marks a release point, so the workflow can follow it.

### Alternative 3: No releases, install from commits
- **Pros**: no workflow to maintain.
- **Cons**: users have to find and copy commit hashes to pin a version.
- **Why not**: a named tag is easier to read, pin and discuss.

## Consequences

### Positive
- A fork version can be installed by its tag, for example `pipx install "git+https://github.com/jakobkretz/amberowl.git@fork-v1.18.0"`.
- Release notes list the pull requests since the previous fork release.
- Upstream's binary workflow never runs on fork tags.

### Negative
- Each version bump on `main` creates a public release, so a bump must be ready to be published.
- Release notes depend on the pull request titles.

### Risks
- A user who pins a tag stays on that version until they reinstall; `strix --update` follows `main` and does not move a pinned install.
- Admin bypass on the tag ruleset exists for emergencies, so a tag can still be changed by an admin.
