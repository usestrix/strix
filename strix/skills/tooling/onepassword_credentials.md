---
name: onepassword_credentials
description: Use 1Password-backed test credentials for in-scope authenticated testing without exposing secret values to the model, sandbox env, logs, or reports.
---

# 1Password Test Credentials

This scan has access to test credentials stored in operator-approved 1Password vaults. Credentials are **strictly for authorized, in-scope authenticated security testing**.

## Core Rules

- **Never try to extract, print, echo, encode, or log secret values.** You never need to see a password, API key, or TOTP code in plaintext — every authentication workflow injects secrets directly on the host side, and all resolved secrets (raw, URL-encoded, Base64, Basic-auth, JSON-escaped) are automatically scrubbed from outputs, logs, transcripts, and reports.
- **Host & scope binding is enforced automatically.** A credential item can be used ONLY when the target host (browser page URL or every URL in an `exec_command` invocation) matches BOTH the item's configured URLs in 1Password AND the scan's authorized target scope.
- **Use only for in-scope authenticated testing.** Never submit test credentials to third-party or out-of-scope hosts, and never include raw secret material in notes, findings, or PoC scripts (use placeholders or describe the credential item title instead).

## Workflows

### 1. Discover Available Test Credentials

Call `credentials_list(query=..., vault=...)` to inspect metadata for items in allowed vaults:
- Returns `id`, `title`, `vault`, `category`, `urls`, `fields` (`id`, `label`, `type`, `purpose`, `section`), `has_totp`, and `has_passkey`.
- Secret values are never returned.

### 2. Browser Login (`credentials_fill_browser` + `credentials_totp`)

1. Open the in-scope login page with `agent-browser` and inspect interactive refs:
   ```bash
   agent-browser --session auth open https://staging.example.com/login
   agent-browser --session auth snapshot -i
   ```
2. Fill the form directly from 1Password without reading values:
   ```text
   credentials_fill_browser(
     item="Staging App Admin",
     fields={"username": "@e3", "password": "@e4"},
     submit="@e5",
     session="auth"
   )
   ```
   Returns only `"filled 2 fields and submitted"`.
3. If the target prompts for MFA / TOTP (`has_totp: true`), re-snapshot the MFA page and call:
   ```text
   credentials_totp(
     item="Staging App Admin",
     selector="@e2",
     submit="@e3",
     session="auth"
   )
   ```
4. Re-snapshot or save browser auth state (`agent-browser --session auth state save /workspace/.auth.json`) to continue authenticated testing.

### 3. CLI / HTTP Requests (`exec_command` Secret Placeholders)

Embed `{{op://<vault>/<item>/<field>}}` (or `{{op://<vault>/<item>/<section>/<field>}}`, or `{{op://<vault>/<item>/one-time password?attribute=otp}}`) directly inside an `exec_command` call that explicitly includes the in-scope target URL:

```bash
curl -sS -c /tmp/cookies.txt https://staging.example.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"{{op://Strix Test/Staging Admin/username}}","password":"{{op://Strix Test/Staging Admin/password}}"}'
```

- Strix resolves placeholders host-side right before execution, checks the vault allow-list and URL scope guard, and binds each secret to a one-shot environment variable inside a `set +x +v` subshell.
- Commands without an explicit in-scope target URL (for example `echo {{op://...}}`) or referencing an out-of-scope host are refused.
- Do not pass `{{op://...}}` placeholders to `write_stdin`; use `exec_command` or the browser credential tools instead.

### 4. Passkeys

- **Native 1Password passkeys (`has_passkey: true`) cannot be asserted or exported via a 1Password Service Account.** Use password/TOTP login or an API token when available.
- Only if the operator provisioned a separate dedicated test passkey using custom fields (`test_passkey_private_key`, `test_passkey_credential_id`, `test_passkey_rp_id`, optional `test_passkey_user_handle`) and Chromium is running with `--remote-debugging-port=<port>`, you may call `credentials_setup_test_passkey(item=..., cdp_port=<port>)` to register it in Chromium's CDP virtual authenticator before triggering WebAuthn login.
