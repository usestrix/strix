# ADR-0021: The web GUI continues only scans that amberowl started here, with unchanged settings

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

The web GUI can continue an unfinished scan from its folder in `amberowl_runs`. The folder is not a trusted input: a local directory target is the code under test, so a file in it, or a copied repository, can contain a run record that someone else wrote. The record holds the instruction, target details, folders, workspace files, test account files, secret sources, scope rules, rate limit and depth that the agents would get again, and the agent history in the folder is read on continue. Showing the page's summary alone is not enough, because the page cannot show all of it, such as the full instruction, target details and agent history.

## Decision

When a scan starts or goes on, amberowl stores a hash of the settings in its `run.json` under `~/.strix/started`, under a name derived from the scan's folder path. The web GUI continues a scan only when that note exists and matches the record as it is now. The page then shows what the scan uses again (targets, folders, files, test accounts, secret sources, scope, rate limit, depth and brief) before the person continues. The start page asks only for the model and an optional budget. The other options come from the scan's record. An enforced scope and a lower rate limit from the command line of `amberowl gui` stay in force.

A scan is refused when the note is missing or does not match. That covers scans started before 1.39.0, scans whose folder was copied or moved, and scans whose record was edited. The message points to `--resume <name>` in the terminal; a scan continued that way is noted and can then be continued in the page. Completed scans, scans without targets or with a workspace mount, scans without an agent state file, and scans whose copied repository is not in amberowl's temporary clone folder or is gone are refused as well.

## Alternatives Considered

### Alternative 1: Show the contents and continue after a click
- **Pros**: No note to keep, and a scan from any folder works.
- **Cons**: The page cannot show everything the agents get, such as the full instruction, target details and the agent history.
- **Why not**: What a person sees is less than what would be used.

### Alternative 2: Keep the note in the scan's folder
- **Pros**: The note moves with a copied folder.
- **Cons**: Whoever can write the record can write the note too.
- **Why not**: The note would prove nothing against a planted record.

## Consequences

### Positive
- A record that amberowl did not write for this home folder is not continued in the page.
- The page and the scan share the same settings when the note matches.

### Negative
- Scans from before 1.39.0 need one `--resume` in the terminal before the page can continue them.
- A copied or moved scan folder needs the same `--resume` step.
- Editing a scan's `run.json` by hand makes the page refuse it.

### Risks
- The note covers only the settings in `run.json`. It does not cover the stored agent history or the notes in the folder. Someone who can write into the folder of an own scan can still change those, and the page uses them.
- The note lives in the home folder of the user. Another account or machine does not have it, so the scan is refused there until `--resume` notes it.
