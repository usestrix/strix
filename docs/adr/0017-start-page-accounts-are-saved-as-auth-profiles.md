# ADR-0017: Start page accounts are saved as an auth profile outside the run folder

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

The start page of `strix gui` lets the operator type test accounts: a name, a password or header, and optionally a TOTP secret and a login page. A scan needs these accounts as an auth profile file, as with `--auth-profile`, and `--resume` reads that file again. The file holds passwords, and a run folder is shared with other people. Secrets typed into a page exist only in the browser and in the process until the scan starts, so they cannot be read from an environment variable later.

## Decision

At the start of the scan the accounts are written to `~/.strix/auth-profiles/<random>.yaml`, with an owner-only folder and file. The secrets go into the vault as with `--auth-profile`, and the run records the path so that `--resume` works. The file stays after the scan until the operator deletes it. A start that fails removes it.

## Alternatives Considered

### Alternative 1: Write the file into the run folder
- **Pros**: The file travels with the run, and `--resume` finds it next to the other run files.
- **Cons**: People share run folders, so the passwords would be shared with them. The run folder can also sit in a source tree that the sandbox mounts.
- **Why not**: The passwords must stay with the operator, outside the run folder.

### Alternative 2: Keep the accounts in memory only
- **Pros**: Nothing is written to disk, and nothing needs deleting.
- **Cons**: A resumed run has no accounts, so `--resume` cannot log in again.
- **Why not**: Resuming is a normal part of a long scan.

### Alternative 3: Store the secrets in the system keychain
- **Pros**: The operating system protects the secrets, and the file holds no passwords.
- **Cons**: It adds a dependency, and there is no keychain on a headless Linux machine.
- **Why not**: The web GUI must work on the same machines as the rest of the fork.

### Alternative 4: Refer to environment variables
- **Pros**: The file holds no secret, which is the design of `password_env`.
- **Cons**: A value typed into the page is not in any environment variable, and the page cannot set one for later.
- **Why not**: The operator would have to export every password before the start, which is what the page is meant to avoid. `--auth-profile` with `password_env` stays the way to use environment variables.

## Consequences

### Positive
- A resumed run can log in with the same accounts.
- The run folder, which people share, holds no passwords.
- The secrets use the same vault and placeholders as `--auth-profile`.

### Negative
- The passwords stay on disk after the scan until the operator deletes the file.
- Each start that succeeds adds one file to `~/.strix/auth-profiles`.

### Risks
- Anyone who can read the operator's home directory can read the file. The file mode limits access to the owner, but it does not protect against other software running as the same user.
- A file that the operator forgets to delete keeps working credentials.
