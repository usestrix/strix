# ADR-0032: The fixed checks use rule sets with a fixed state

**Date**: 2026-12-23
**Status**: accepted
**Deciders**: fork maintainer

## Context

Known flaws in JavaScript libraries and products are found by rules that change every day (retire, nuclei-templates). Rules loaded during a scan make two scans incomparable, need the network, and run whatever was published last. Many public templates also do more than read: they sign in, write files, run commands or call a public callback server. The checks of ADR-0029 run without a model that could judge that, against systems in production.

## Decision

The rules are pinned by version and checksum in `containers/Dockerfile.fork` and are part of the sandbox image, not writable for the scan. `checks.json` names their state.

- **Templates by allow list.** `strix/core/checks/nuclei_templates.json` names every template of each mode with its checksum. `scripts/nuclei_lists.py` writes it; `template_filter.py` accepts only templates that consist of known fields and send `GET` or `HEAD` to the target itself. Templates that pass and still do more than read are left out by name, with a reason. The list belongs to one release of the templates; with any other the check is skipped.
- **Depth.** `quick` has a short list of common mistakes, `standard` adds critical and high CVEs known to be exploited, `deep` critical and high CVEs since 2021.
- **A hit is a lead.** Neither a template nor the version of a library proves a flaw. An agent confirms it.
- **No silent gaps.** nuclei reports every template, also without a hit. The start page is requested before and after each part of the list; if it answers differently, the part does not count and the check stops.
- **Comparison.** A re-test compares template by template. `fixed` needs the same checksum, a result without an error, and a clear answer at the address of the earlier hit. A library flaw is `fixed` when the library reached the version with the fix, whatever the state of the rules.

- **An option for newer rules.** `--fresh-rules` loads the newest release for one scan. The host loads it, not the sandbox. The list still decides by name, and the new text of a template has to pass the filter again. Such scans are not meant for comparison.

## Alternatives Considered

### Alternative 1: Load the newest rules at the start of every scan
- **Pros**: always current.
- **Cons**: results differ without a change of the target, needs the network, runs unreviewed templates.
- **Why not**: a comparable baseline is the purpose of the fixed checks. It can be an option beside them.

### Alternative 2: Choose templates by tag and severity at run time
- **Pros**: no list to maintain.
- **Cons**: tags are set by authors and do not say whether a template changes something.
- **Why not**: reading the templates showed sign-ins and commands under harmless tags.

### Alternative 3: Leave nuclei to the agents
- **Pros**: no new code.
- **Cons**: an agent decides each time whether and with which templates it runs.
- **Why not**: that is what the fixed checks replace. Agents can still run it as before.

## Consequences

### Positive
- Equal targets give equal results, without network and model costs.
- No template runs that nobody approved.

### Negative
- New CVEs reach the checks only with a new state of the rules, which needs a new list and a new image.
- The strict filter also refuses harmless templates that use fields it does not know.

### Risks
- A `GET` request can change something in a badly built application. The filter lowers this risk and cannot exclude it.
- The rules age. An agent can still look up newer flaws.
