# ADR-0047: amberowl gets its own base image, used only once an image is published

**Date**: 2026-12-24
**Status**: proposed
**Deciders**: Jakob Kretz

## Context

The sandbox image is built on the user's computer on top of the Strix image ([ADR-0031](0031-sandbox-image-built-on-the-users-computer.md)). The lower layers of the Strix image still hold Caido and Nmap, so the result may not be published ([ADR-0041](0041-licence-rules-for-a-published-image.md)). Its recipe also installs many tools in whatever version is the latest on the day of the build.

## Decision

`containers/Dockerfile.base` builds the tools on the official Kali image, pinned by digest, without a layer of the Strix image. `Dockerfile.fork` stays as it is and is built on top of it with `--build-arg BASE_IMAGE=…`.

Scans keep the Strix base until amberowl publishes an image that meets the rules of ADR-0041. Until then the own base is only built for tests.

- The tools and versions are those of the Strix image, so that a change of the base is not also an upgrade. Making the image smaller comes later and needs evidence that no scan gets worse.
- Tools from outside the Kali archive have a fixed version, a commit or a checksum. The packages that npm, pip and pipx load along with them are not fixed.
- Kali packages are those of the day of the build. An exact version cannot be kept, because the archive drops old ones.
- The scripts of npm packages do not run, because they download programs without a checksum. tree-sitter is therefore installed from its release. In the Strix image it does not start: npm blocks its script there, and `fork-check.sh` only sees that the command exists.
- The Python packages `semver` and `tenacity`, which came with the SDK of Caido, are left out.
- The reference for a comparison is the pinned Strix image, not its recipe.

## Alternatives Considered

### Users build the whole base themselves
- **Pros**: no layer of the Strix image on any computer.
- **Cons**: many more downloads that can fail, a longer build, and different Kali packages for each user.
- **Why not**: the licence rules apply to passing an image on, which a local build does not do. It stays the way out if the Strix image disappears.

### One Dockerfile for everything
- **Pros**: one build command.
- **Cons**: the Strix base and the own base could not be exchanged for a comparison.
- **Why not**: the comparison is what shows that scans do not get worse.

### Debian instead of Kali
- **Pros**: dated snapshots of the archive, so the packages could be fixed.
- **Cons**: several of the tools are not in Debian and would have to be built or downloaded one by one.
- **Why not**: more to maintain. The digest of a published image fixes its content as well.

## Consequences

### Positive
- There is a way to an image that can be published, and a way out if the Strix image disappears.
- The licence texts and notices of the Kali packages stay in the image.

### Negative
- Two recipes have to be kept in step until the switch.
- Security fixes of the tools with a fixed version have to be followed by hand.

### Risks
- A tool, a setting or a file that the Strix image had by accident is missing. `fork-check.sh` does not see all of that, so commands, packages, versions and settings of both images are compared as well.
- The list of rules that nuclei leaves out comes from the same commit as its rules, which `Dockerfile.fork` names. A test compares the two.
- An old digest of Kali can fail to update once its signing keys change. It has to be renewed now and then.

## Still open before publishing

The checklist of ADR-0041 applies. Not done yet: the certificate authority made at the start of the container, `jsniper.sh` left out, naabu built without Nmap's lists of ports, rockyou only after a question, the licence texts of the programs that do not come from Kali, a list of components, the sources that some licences ask for, and the terms of trivy's database.
