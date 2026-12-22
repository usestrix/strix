# ADR-0016: AWS SSO sign-in uses the authorization code flow with PKCE

**Date**: 2026-12-22
**Status**: accepted
**Deciders**: fork maintainer

## Context

The start page of `strix gui` and the "Sign in again" card sign in to an AWS SSO profile so that the model can be called. Until now they always used the device code flow: the page shows a code and an address, and the user confirms the code in the browser. A device code can be phished, because anyone can start such a sign-in and send the code to a victim, who then approves it. The AWS CLI moved to the authorization code flow with PKCE for profiles with an `sso-session` section, where the browser returns to a local address and there is no code to compare.

## Decision

For a profile with an `sso-session` section, the browser opens on this computer and the sign-in returns to a temporary `127.0.0.1` address, with PKCE and a state value. The device code flow stays for profiles without an `sso-session` section, for `strix gui --no-open`, and when the user chooses "Use a code instead". If AWS refuses a sign-in, the page shows the reason and does not switch to a code by itself.

## Alternatives Considered

### Alternative 1: Keep the device code flow only
- **Pros**: One flow, the same on every machine, and it works when the browser runs on another computer.
- **Cons**: A sign-in started by someone else can be completed by a victim who types the code.
- **Why not**: The phishing risk is the reason for the change.

### Alternative 2: Fall back to the device code automatically when the browser sign-in fails
- **Pros**: A refused or failed sign-in still ends with a code the user can use.
- **Cons**: The user does not notice that the safer flow was replaced by the weaker one.
- **Why not**: It is a downgrade nobody notices.

### Alternative 3: Start the `aws` CLI for the sign-in
- **Pros**: The AWS CLI implements the flow and its token cache is the one that is read.
- **Cons**: The CLI may not be installed on the user's computer.
- **Why not**: The sign-in must work without it.

## Consequences

### Positive
- A sign-in that the browser on this computer completes needs no code to be compared.
- The tokens are written where the `aws` CLI and boto3 read them, as before.

### Negative
- Two flows exist, and the page must explain which one it uses.
- A browser on another computer cannot complete the PKCE flow, so the user must choose "Use a code instead" there.
- Profiles without an `sso-session` section keep the device code flow, with the phishing risk that comes with it.

### Risks
- The flow is not tested with a real AWS account.
