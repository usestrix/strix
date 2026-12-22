# ADR-0020: No Strix name in the interface and no connection to Strix servers

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

ADR-0012 named the fork amberowl and kept the internal names. The upstream project also runs Strix Cloud: a `strix cloud` command group with its own login, e-mail verification and report mail in the local viewer, a feedback form, and usage telemetry to PostHog and Scarf. The fork still carried these, so the terminal help, the PDF cover and the viewer showed the Strix Cloud name, and the commands signed users in to another company's servers. This conflicts with ADR-0003.

## Decision

amberowl shows its own name in the terminal, the help, the reports (PDF, HTML and the SARIF tool name) and the viewer. It sends no usage data. The `strix cloud` commands and their login, the viewer's e-mail verification, report mail and feedback, and the Strix Cloud adverts are removed. The telemetry modules stay, but their send function does nothing, so upstream changes to their callers still merge. The package, the `STRIX_*` variables, `~/.strix` and the `strix` command keep their names, as ADR-0012 says. `STRIX_TELEMETRY` and `STRIX_APP_URL` no longer exist.

## Alternatives Considered

### Alternative 1: Keep `strix cloud` but hide it
- **Pros**: Fewer changes now; the code stays in one place for upstream merges.
- **Cons**: The hidden command still connects to app.strix.ai and needs a login, and anyone who finds it can use it.
- **Why not**: A hidden command still sends data to another company's servers, which the fork must not do.

### Alternative 2: Delete the telemetry modules completely
- **Pros**: Less code, and no call that does nothing.
- **Cons**: Upstream changes these modules often, and their callers are spread across the code, so every upstream merge would conflict.
- **Why not**: The send function already does nothing, so deleting the modules gains no safety and costs a conflict at every sync.

### Alternative 3: Rename the package and the variables too
- **Pros**: One name everywhere.
- **Cons**: Conflicts in nearly every upstream sync, and breaks installs, scripts, settings and saved scans.
- **Why not**: The same reasons as ADR-0012. Users see the new name, which is enough.

## Consequences

### Positive
- amberowl sends no usage data and connects to no Strix server.
- Users see amberowl in every place they read, and the viewer no longer asks for an e-mail address.
- `tests/test_branding.py` checks the name in the help and the viewer, and that nothing sends data.

### Negative
- `STRIX_TELEMETRY` and `STRIX_APP_URL` do nothing now. Setting them has no effect.
- The SARIF tool name changed, so a code scanning service may list existing findings once as new.
- The viewer's PDF download is not encrypted. `amberowl report --format pdf` still encrypts.

### Risks
- An upstream change to a deleted file (for example `strix/interface/cloud/`, `platform_cli.py` or `viewer/auth.py`) gives a modify/delete conflict on merge. Resolve it by keeping the file deleted.
- A merge can bring back a Strix server address in the Python code. `tests/test_branding.py` fails in that case. The one allowed address is the install address that the upstream update notice prints in `strix/interface/update_check.py`; the upstream self-update is not called.
- Upstream docs and skills still tell users to install from strix.ai or to use Strix Cloud. They install upstream Strix, not this fork.
