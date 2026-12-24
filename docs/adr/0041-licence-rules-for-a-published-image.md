# ADR-0041: Licence rules for a published sandbox image

**Date**: 2026-12-23, decided 2026-12-24
**Status**: accepted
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

What amberowl does not pass on, the user can load:

- **Ask first.** amberowl asks once, at the start in the terminal or in the web GUI. It names the file, its source, its size and why it is not included. Without a yes nothing is loaded, and the scan runs without it. A headless run (`-n`) cannot ask, so it loads only what a setting allows.
- **Load once, before the scan.** The file comes from its publisher, is checked against a fixed SHA256 and goes into a layer that is built on the user's computer on top of the published image. Nothing is loaded while a scan runs (ADR-0032).
- **rockyou** is the first file handled this way.

Nmap leaves the image. amberowl gets a small port scan of its own that makes plain TCP connections. It replaces the choice of Nmap in ADR-0035; the rules of that check stay. It uses no data files of Nmap, so the list of the most common ports has to come from another source. The names and versions of services become simpler or are lost. A user can still install Nmap for the agents.

Lists of ports taken from Nmap leave the image as well, but not the tools that contain them. On 2026-12-24 the programs in the local image were searched for Nmap's list of the 1000 most common ports:

- **naabu** contains it, character for character, although naabu itself is under MIT. The published image therefore gets an own build of naabu, in which amberowl's list of common ports (`strix/core/checks/common_ports.py`, ADR-0043) replaces Nmap's. naabu stays, because without Nmap it is the agents' tool for ports in internal networks.
- **SecLists** has `Discovery/Infrastructure/nmap-ports-top1000.txt`. It differs from the current list, but its name says where it comes from. The file is removed.
- nuclei, subfinder, ffuf, trivy, httpx, katana, vulnx, gospider, govulncheck and interactsh-client do not contain the list.

### What may be in the image

| Group | Tools | Condition |
|-------|-------|-----------|
| Permissive (MIT, BSD, Apache-2.0) | nuclei and its templates, httpx, katana, subfinder, interactsh, vulnx, gospider, ffuf, gitleaks, trivy, retire.js, wafw00f, bandit, hashcat, mitmproxy, agent-browser, JS-Snooper | Ship the licence texts, also those of the libraries compiled into the Go programs |
| Copyleft (GPL, AGPL, LGPL) | sqlmap, wapiti, testssl.sh, dirsearch, jwt_tool, john, arjun, trufflehog, opengrep, many system packages | Ship the licence texts and offer the source of the exact version |
| opengrep rules (LGPL-2.1 with Commons Clause) | `/opt/opengrep-rules` | Only free of charge. The clause forbids selling, which can include paid hosting and consulting |
| SecLists | `/usr/share/seclists` | Name the authors, say that the collection is shortened, and leave out Nmap's port list. Upstream states MIT, the Kali package CC BY-SA 3.0 |
| Database of trivy (ADR-0037) | `/opt/amberowl-rules/trivy` | Only after a review: it collects advisories from many sources, each with its own terms. Otherwise trivy loads it on the user's computer |
| Not allowed | Caido, `jsniper.sh`, rockyou, Nmap with ncat and ndiff | In this order: no permission; no licence; a leaked password list with unclear rights; a licence (NPSL 0.95) that counts software designed to run Nmap and parse its results as a derivative work, while amberowl is under Apache-2.0 |
| Only as an own build | naabu | MIT, but the released program contains a port list from Nmap. The build replaces it, and its licence text is shipped |

A tool that is not listed here is checked before it goes into the image.

### Checklist before the first publication

- [ ] Caido and its SDK are gone, and the image does not use the Strix image as its base.
- [ ] `jsniper.sh` is removed, or its author has added a licence.
- [ ] rockyou is removed, and amberowl asks whether to load it.
- [x] `strix/core/checks/ports.py` uses amberowl's own port scan (ADR-0043).
- [x] nmap, ncat and ndiff are removed, also from the prompts and the skills.
- [ ] naabu is built from source without Nmap's port lists. The build fails if its source no longer looks as expected, so that a new version cannot bring the list back.
- [x] Nmap's port list is removed from SecLists.
- [ ] A search of the finished image finds no other copy of that list, and no lower layer still holds the removed packages.
- [ ] The terms of the sources in the trivy database are reviewed, or the user downloads it.
- [ ] The build keeps `/usr/share/doc/*/copyright` and collects the licence texts of the Go, Python, npm and directly downloaded programs.
- [ ] Every release has a list of all components with version and licence (SBOM). The build fails on an unknown or forbidden licence.
- [ ] The source of all copyleft components is archived for every release, in the exact version. Kali is a rolling distribution, so a link to its archive is not enough.
- [ ] The CA key is created when the container starts, and no layer contains one.
- [ ] The image labels name amberowl. The inherited title "Kali Linux" and vendor "OffSec" are overwritten. "Kali" and "Strix" only describe the origin.
- [ ] `NOTICE` and the image page state the licences and where the source is.
- [ ] The open questions below are answered.

### Open questions

- Will anything around the image cost money later? A new ADR can decide that. Versions that are already published stay free. The opengrep rules would have to be replaced, because their licence forbids selling, and sqlmap needs legal advice.
- Will amberowl run as a hosted service? Then the AGPL applies to the service as well.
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
- **Cons**: sqlmap, wapiti and testssl.sh would be missing, and the system packages contain copyleft software anyway.
- **Why not**: the scans would lose tools, and the duty to offer source would remain.

### Alternative 4: Keep Nmap
- **Pros**: the port scan stays as it is, with the names and versions of services.
- **Cons**: needs a waiver from the Nmap project. If Nmap is loaded automatically instead, its licence still counts that as included for a proprietary installer, which could matter in a paid version.
- **Why not**: the port scan only needs plain connections, and those also tell a closed port from a silent one.

### Alternative 5: Leave naabu out
- **Pros**: no own build that has to follow every release.
- **Cons**: amberowl's own port scan (ADR-0043) serves the fixed checks. It does not cover ranges of hosts, UDP or host discovery.
- **Why not**: together with Nmap, the agents would lose their last tool for internal networks.

## Consequences

### Positive
- It is clear which tools can go into a published image and what is still missing.
- Several items, such as the CA key and the licence texts, can be done while the own base is built.

### Negative
- Every release needs storage for the source archive and a licence check in the build.
- New tools need a licence check first.
- The port scan says less about the service behind a port.
- The own build of naabu has to follow its releases.
- Without Nmap, the replacements for UDP scans, password tests and Active Directory in internal networks still have to be proven. Tests of websites hardly notice it.
- Users answer one more question before their first scan.

### Risks
- Asking the user does not settle the rights to a file. Its terms still apply to the user, and the question says so.
- A licence can change between versions. The check in the build has to run for every release, not once.
- Some package metadata is contradictory (arjun states both GPL-3.0 and AGPL-3.0). In doubt the stricter licence applies.
