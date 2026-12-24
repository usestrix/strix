# ADR-0041: Licence rules for a published sandbox image

**Date**: 2026-12-23
**Status**: proposed
**Deciders**: fork maintainer

## Context

amberowl publishes no sandbox image, because the image contains Caido (ADR-0031). Once amberowl's own proxy has replaced Caido (ADR-0033, ADR-0039), an own image becomes possible. Whoever publishes an image passes on every program in every layer and has to follow each licence.

The local image `1.4.2-fork.4` was checked on 2026-12-23. Besides Caido, these points stand in the way:

- `jsniper.sh` has no licence in its repository, so nothing permits passing it on.
- The image is built on `ghcr.io/usestrix/strix-sandbox`. Caido stays in those layers even if a later layer deletes it.
- `containers/Dockerfile` empties `/usr/share/doc`. Of 958 installed Debian packages, 49 still have their copyright file.
- The private key of the test CA (`/app/certs/ca.key`) is part of the image, so every user would share it.

This is a technical review, not legal advice.

## Decision

amberowl may publish an image only when every item of the checklist below is met. The image is free of charge and built on an own base, not on the Strix image. Until then ADR-0031 stays in force: the image is built on the user's computer.

### What may be in the image

| Group | Tools | Condition |
|-------|-------|-----------|
| Permissive (MIT, BSD, Apache-2.0) | nuclei and its templates, httpx, katana, subfinder, naabu, interactsh, vulnx, gospider, ffuf, gitleaks, trivy, retire.js, wafw00f, bandit, hashcat, mitmproxy, agent-browser, JS-Snooper | Ship the licence texts, also those of the libraries compiled into the Go programs |
| Copyleft (GPL, AGPL, LGPL) | sqlmap, wapiti, testssl.sh, dirsearch, jwt_tool, john, arjun, trufflehog, opengrep, many system packages | Ship the licence texts and offer the source of the exact version |
| Nmap (NPSL 0.95) | nmap, ncat, ndiff | As copyleft. The licence counts software designed to run Nmap and parse its results as a derivative work, and the port scan of ADR-0035 does exactly that: see the checklist. A hosted service has to show a notice with a link to nmap.org |
| opengrep rules (LGPL-2.1 with Commons Clause) | `/opt/opengrep-rules` | Only free of charge. The clause forbids selling, which can include paid hosting and consulting |
| SecLists | `/usr/share/seclists` | Name the authors. Upstream states MIT, the Kali package CC BY-SA 3.0 |
| Database of trivy (ADR-0037) | `/opt/amberowl-rules/trivy` | Not reviewed yet. It collects advisories from many sources, each with its own terms |
| Not allowed | Caido, `jsniper.sh`, rockyou | No permission, no licence, and a leaked password list with unclear rights |

A tool that is not listed here is checked before it goes into the image.

### Checklist before the first publication

- [ ] Caido and its SDK are gone, and the image does not use the Strix image as its base.
- [ ] `jsniper.sh` is removed, or its author has added a licence.
- [ ] rockyou is removed. A user who needs it downloads it.
- [ ] The use of Nmap is settled. `strix/core/checks/ports.py` runs it and reads its output, and amberowl is under Apache-2.0, not under the NPSL. Ways out: a waiver from the Nmap project (the licence offers to ask for one), an image without Nmap that the user adds, or another port scanner.
- [ ] The terms of the sources in the trivy database are reviewed, or the user downloads it.
- [ ] The build keeps `/usr/share/doc/*/copyright` and collects the licence texts of the Go, Python, npm and directly downloaded programs.
- [ ] Every release has a list of all components with version and licence (SBOM). The build fails on an unknown or forbidden licence.
- [ ] The source of all copyleft components is archived for every release, in the exact version. Kali is a rolling distribution, so a link to its archive is not enough.
- [ ] The CA key is created when the container starts, and no layer contains one.
- [ ] The image labels name amberowl. The inherited title "Kali Linux" and vendor "OffSec" are overwritten. "Kali" and "Strix" only describe the origin.
- [ ] `NOTICE` and the image page state the licences and where the source is.
- [ ] The open questions below are answered.

### Open questions

- Will anything around the image cost money? Then the opengrep rules, Nmap and sqlmap have to be reviewed again, with legal advice.
- Will amberowl run as a hosted service? Then the AGPL and the Nmap notice apply to the service as well.
- sqlmap also counts programs that run it and parse its results as derived works. No code of amberowl parses sqlmap's output, but an agent reads it. Is that acceptable to the sqlmap authors?
- Do section 202c of the German Criminal Code or the EU Cyber Resilience Act put duties on the publisher? Neither has been reviewed.

## Alternatives Considered

### Alternative 1: Keep building the image on the user's computer
- **Pros**: amberowl passes on no tools itself, so it has far fewer duties.
- **Cons**: the first scan takes long, and two computers do not get the same image.
- **Why not**: it remains the solution until the checklist is met, and it is the way back if the duties turn out too heavy.

### Alternative 2: Publish the current image without Caido
- **Pros**: little work.
- **Cons**: the Strix layers still contain Caido, and licence texts and source are missing.
- **Why not**: it would break several licences.

### Alternative 3: Only permissively licensed tools
- **Pros**: no duty to offer source for the tools.
- **Cons**: sqlmap, nmap, wapiti and testssl.sh would be missing, and the system packages contain copyleft software anyway.
- **Why not**: the scans would lose tools, and the duty to offer source would remain.

## Consequences

### Positive
- It is clear which tools can go into a published image and what is still missing.
- Several items, such as the CA key and the licence texts, can be done while the own base is built.

### Negative
- Every release needs storage for the source archive and a licence check in the build.
- New tools need a licence check first.

### Risks
- A licence can change between versions. The check in the build has to run for every release, not once.
- Some package metadata is contradictory (arjun states both GPL-3.0 and AGPL-3.0). In doubt the stricter licence applies.
