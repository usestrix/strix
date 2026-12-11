---
name: mcpguard_passive_preflight
description: Run a deterministic MCPGuard passive preflight on reviewed MCP configs and agent rules before Strix performs authorized active probing
license: Apache-2.0
metadata:
  author: Zluowa
  homepage: https://github.com/Zluowa/mcpguard-kit
---

# MCPGuard passive preflight

Use this skill when an authorized Strix assessment includes MCP server configuration, agent rules, or an MCP-enabled repository. The preflight is a static gate that supplies context to the active assessment; it is not an exploit test.

## Boundary

- Work only on a repository, configuration bundle, or MCP server that the operator owns or has written permission to test.
- Review the exact files before running any command. A stdio MCP command is executable configuration, and a mutable package tag can change what runs.
- Keep this stage passive. It must not initialize an unreviewed MCP server, call a tool, send a request to a target, or claim exploit confirmation.
- Treat every static finding as a lead until an authorized Strix active stage validates the behavior at the target.

## Deterministic preflight

From the reviewed repository root, pin the released tarball and run the repository audit:

```bash
mkdir -p .strix/mcpguard
MCPGUARD_URL=https://github.com/Zluowa/mcpguard-kit/releases/download/v1.3.0/mcpguard-loopbreaker-1.3.0.tgz
npm exec --yes --package="$MCPGUARD_URL" -- \
  mcpguard audit-repo . --sarif > .strix/mcpguard/findings.sarif
```

For an isolated MCP JSON/JSONC file:

```bash
npm exec --yes --package="$MCPGUARD_URL" -- \
  mcpguard audit-mcp path/to/mcp.json --sarif > .strix/mcpguard/mcp.sarif
```

The v1.3.0 release asset used above has SHA-256 `C60DBA1F3E68B3BFF6CD085957305B1223B0DEE2D6A4503C0EE20AAC6D013EE3`. Verify the downloaded asset against the release page before a sensitive or repeatable run; if the hash does not match, stop and resolve the supply-chain discrepancy.

MCPGuard returns deterministic exit codes: `0` for clean/advisory output, `4` for critical/high security findings, and `1` for invalid input. Preserve the SARIF output and exit code in the Strix run workspace.

## Handoff to active testing

Map each finding into the active plan without changing its evidence class:

| Passive signal | Active follow-up |
| --- | --- |
| Hard-coded credential, URL secret, or plaintext transport | Confirm whether the value is reachable, accepted, and authorized at the target; redact secrets from reports |
| Broad filesystem scope or risky process flags | Test the effective authority with a synthetic fixture and least-privileged control |
| Unpinned package/image or mutable MCP command | Resolve the exact artifact identity and inspect the launch boundary before any execution |
| Agent-rule backdoor or invisible Unicode | Trace whether the file is loaded and whether it changes a privileged decision |
| No static finding | Continue authorized discovery; a clean passive result does not prove runtime safety |

Use Strix's active tools only after the target and authorization are established. Report a vulnerability only when the active stage records a reproducible target-side effect. Keep the MCPGuard SARIF as a separate passive artifact and mark `exploitConfirmed: false` for every passive finding.

## Validation and cleanup

Record:

1. target path and protocol/config revision;
2. MCPGuard package URL and verified digest;
3. command, exit code, and SARIF artifact path;
4. Strix model/runtime and active probe authorization;
5. target-side evidence for any confirmed finding;
6. synthetic data cleanup and revoked test credentials.

Do not treat a model statement, a static scanner line, or a failed initialization as proof of exploitation.
