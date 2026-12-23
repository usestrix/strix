# ADR-0001: The fork sandbox image extends the upstream image

**Date**: 2026-12-16 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

> Since [ADR-0031](0031-sandbox-image-built-on-the-users-computer.md) the image is built on the user's computer and no longer published.

## Context

Agents need wordlists, hash cracking and metadata tools that the upstream sandbox does not ship. The upstream image keeps changing, and every tool in it is something agents and skills already rely on. Extra tools also widen the supply-chain surface of a container that runs attacker-facing commands.

## Decision

`containers/Dockerfile.fork` builds `FROM` the upstream sandbox, pinned by digest, and only adds tools. `containers/fork-check.sh` fails the build if an upstream tool goes missing, nmap keeps raw-socket capabilities, exiftool is older than the version that fixes its known CVEs, or banned content ships. New tools come from the signed Kali archive or as checksum-verified releases and reviewed, pinned commits.

## Alternatives Considered

### Alternative 1: Own image from scratch
- **Pros**: full control over size and contents
- **Cons**: every upstream tool and fix has to be re-added by hand
- **Why not**: drift from upstream would silently remove tools agents expect

### Alternative 2: Install extra tools at scan start
- **Pros**: no image to publish
- **Cons**: slower scans, network access at start, unpinned versions
- **Why not**: not reproducible and not reviewable

## Consequences

### Positive
- The fork has at least everything upstream has; the build proves it.
- Tool versions are pinned and reviewed.

### Negative
- A larger image (SecLists alone is several hundred MB after trimming).
- Each upstream image release needs a rebuild and a new fork tag.

### Risks
- A pinned tool ages: `fork-check.sh` enforces a minimum exiftool version today; other tools need the same check when a CVE affects them.
