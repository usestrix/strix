# ADR-0031: The default sandbox image is built on the user's computer

**Date**: 2026-12-23
**Status**: accepted
**Deciders**: fork maintainer

## Context

amberowl published its default sandbox image (ADR-0010) as `ghcr.io/jakobkretz/amberowl-sandbox`. The image contains the Caido CLI. Caido is not open source, and its terms of use (version of 2026-07-01, read on 2026-12-23) do not allow redistribution without permission. The fork cannot pass the image on, so the published packages were deleted on 2026-12-23. Whether Caido permits redistribution is still open and has to be asked; this record does not assume an answer.

## Decision

amberowl publishes no sandbox image. The default image `amberowl-sandbox:<version>` is built on the user's computer by the first scan, from `containers/Dockerfile.fork` (`strix/runtime/sandbox_image.py`). Docker loads the upstream image `ghcr.io/usestrix/strix-sandbox`, pinned by digest in the Dockerfile, from its publisher and adds the fork's tools. A local image that already has the name is used as it is; an image downloaded under a former name is given the new name, without a build. `STRIX_IMAGE` still names any other image, which is downloaded as before.

## Alternatives Considered

### Alternative 1: Keep publishing and ask Caido first
- **Pros**: one image for everyone, digest-pinned, with a build provenance attestation.
- **Cons**: the fork would redistribute Caido without a known permission until the answer comes.
- **Why not**: the risk lasts as long as the question is open, and the answer may be no.

### Alternative 2: An image without Caido that downloads Caido at first start
- **Pros**: nothing with Caido is redistributed.
- **Cons**: the whole image would have to be built by us, and the terms are silent on automatic downloads.
- **Why not**: it is still a possible later step, once the terms are clear and the image is built from source.

### Alternative 3: mitmproxy instead of Caido
- **Pros**: open source, so it can be published.
- **Cons**: search, sitemap and replay would have to be rebuilt. In a local test it passed fewer unusual requests unchanged.
- **Why not**: the proxy is what the agents use for evidence, and a weaker proxy would change what the scans find.

## Consequences

### Positive
- No Caido binary is passed on by the fork.
- A scan no longer depends on a package that the fork owns.

### Negative
- The first scan downloads several GB and builds the image, which can take a while. It needs BuildKit (`docker buildx`), which current Docker has.
- A local build is not bit-identical between computers, because the Kali packages come from the current archive. Only the upstream base image is pinned by digest.
- Versions up to 1.49.0 can no longer download their image; the user has to update amberowl.
- CI runners build the image on every run that needs it. The `sandbox-pin` job checks the pinned upstream base image, and `sandbox-fork.yml` only builds and checks the image on pull requests. There is no build provenance attestation any more.

### Risks
- The upstream image may disappear or change its terms. Then the base image cannot be built, and the digest pin in `containers/Dockerfile.fork` has to be moved to a new source.
- Whether Caido permits redistribution is still open. Until it is answered, the fork does not publish an image.
