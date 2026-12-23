# ADR-0010: The default sandbox image is pinned by digest

**Date**: 2026-12-21
**Status**: superseded by [ADR-0031](0031-sandbox-image-built-on-the-users-computer.md)
**Deciders**: fork maintainer

> Superseded by ADR-0031: amberowl no longer publishes the image, so there is no published digest to pin. The text below is kept as it was.

## Context

Every scan runs agents inside `ghcr.io/jakobkretz/strix-sandbox`, with the target's data and the scan's credentials. Strix pulled it by tag. A tag is a movable pointer: anyone who gets write access to the package (a leaked token, a compromised workflow) can point the published tag at another image, and every new install would run it. The fork workflow already refuses to overwrite a tag, but that only guards the workflow, not the registry.

## Decision

`RuntimeSettings.image` and `scripts/install.sh` name the image as `tag@sha256:<index digest>`. Docker then pulls exactly that image and refuses anything else. CI job `sandbox-pin` checks on every PR and push that the tag still points to the pinned digest, and images published by `sandbox-fork.yml` get a GitHub build provenance attestation.

## Alternatives Considered

### Alternative 1: Keep the tag, rely on the publish guard
- **Pros**: one PR per image change.
- **Cons**: a moved tag reaches users silently.
- **Why not**: the guard protects the workflow, not the registry.

### Alternative 2: Verify a cosign signature before every pull
- **Pros**: also covers images named by tag through `STRIX_IMAGE`.
- **Cons**: a third-party action and a cosign binary on every user machine.
- **Why not**: a digest gives the same guarantee for the default without new tools; the attestation stays available for manual checks (`gh attestation verify`).

## Consequences

### Positive
- A swapped tag can no longer change what a default install runs.
- A moved tag fails CI, so it is noticed.

### Negative
- A new image takes two PRs: bump `IMAGE_TAG` (publishes on merge), then pin the published digest.

### Risks
- A user who sets `STRIX_IMAGE` to a bare tag gets no pinning; the configuration reference says so.

**Note (2026-12-23)**: since 1.45.2 the package is named `ghcr.io/jakobkretz/amberowl-sandbox`. Its first image is a copy of `strix-sandbox:1.4.2-fork.3` with the same digest. The former package stays for earlier versions.
