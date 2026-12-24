# Codemaps Index

Updated: 2026-12-24

Module maps for amberowl's Python code (a fork of Strix). Each page lists purpose, key files, entry points (verified names), data flow and the fork features that live in that area. For the whole picture start with [../FORK_ONBOARDING.md](../FORK_ONBOARDING.md); for a guided walk through the fork's features open `.tours/feature-explainer-fork-features.tour` with the CodeTour extension.

## Areas

| Codemap | Package | Covers |
|---------|---------|--------|
| [agents.md](agents.md) | `strix/agents` | Agent factory, system prompt, per-tool wrappers |
| [core.md](core.md) | `strix/core` | Scan runner, agent loop, scope policy, secret vault, found secrets, auth profiles, retest, OAST, traffic limits, action approval |
| [tools.md](tools.md) | `strix/tools` | Agent-facing tool families, output bounding, MCP client |
| [runtime.md](runtime.md) | `strix/runtime`, `containers/` | Docker sandbox, proxy environment, scope warden, sandbox image, the recording proxy (`containers/proxy`) and in-container scripts |
| [report.md](report.md) | `strix/report` | Report state, writers, HTML/SARIF/DOCX, CVSS 4.0, OWASP/CWE, dedupe, attack chains, usage ledger |
| [interface.md](interface.md) | `strix/interface` (Python) | CLI, scan setup, TUI launcher and backend, `report`, `view`, `auth`, completions, the name shown (`branding.py`) |

Not covered by a codemap yet: `strix/llm` (provider calls, compaction, context budget), `strix/config` (settings and models; see `strix/config/settings.py`), `strix/telemetry`, `strix/skills` (knowledge packs), `strix/utils`, and `benchmarks/`.

## Request Path

```
interface (CLI/TUI)  ->  core (runner, scope, vault)  ->  agents (factory, prompts)
     ->  tools (families, MCP)  ->  runtime (sandbox, warden)
core/report (writers, ledger)  <-  tools/reporting  and  core/hooks
```

Details: [agents.md](agents.md) for the factory wrappers, [runtime.md](runtime.md) for how hard scope reaches the network.

## Fork Features by Area

| Feature | Switch | Codemap |
|---------|--------|---------|
| Auth profiles and secret vault | `--auth-profile`, `--secret` | [core.md](core.md), [agents.md](agents.md) |
| Found secrets masked | always on | [core.md](core.md) |
| Hard scope (tools and network) | `--hard-scope`, `--scope-allow`, `--scope-passage` | [core.md](core.md), [runtime.md](runtime.md) |
| Coverage, app model, attack chains, threat model | agent tools | [tools.md](tools.md) |
| Multi-identity and anomaly testing | agent tools | [tools.md](tools.md), [core.md](core.md) |
| Recorded traffic, search and replay | `list_requests`, `repeat_request`, search language | [tools.md](tools.md), [runtime.md](runtime.md) |
| Retest an earlier run | `--retest` | [core.md](core.md), [report.md](report.md) |
| Traffic limits | `--rate-limit` | [core.md](core.md) |
| Fixed checks without a model | `--checks`, `--check-level`, `--fresh-rules`, `--all-ports` | [core.md](core.md) |
| Action approval | `STRIX_ACTION_APPROVALS` | [core.md](core.md) |
| CVSS 4.0, OWASP/CWE mapping, dedupe, attack chains | `--cvss-version`, default | [report.md](report.md) |
| Report formats and language | `strix report --format`, `--report-language` | [report.md](report.md), [interface.md](interface.md) |
| Names and no server connection | `amberowl --version`, no usage data | [interface.md](interface.md), [../adr/0020-no-strix-name-and-no-strix-servers.md](../adr/0020-no-strix-name-and-no-strix-servers.md) |
| Web search without target data | `STRIX_WEB_SEARCH_ALLOW_TARGET` | [tools.md](tools.md) |
| Fork sandbox image and resource limits | `STRIX_SANDBOX_*`, `STRIX_IMAGE` | [runtime.md](runtime.md) |
| Lean per-scan prompts | automatic | [agents.md](agents.md) |

## Related Docs

- [../FORK_ONBOARDING.md](../FORK_ONBOARDING.md) - fork overview, conventions, common tasks
- [../contributing.mdx](../contributing.mdx) - development setup
- [../usage/cli.mdx](../usage/cli.mdx) - CLI flags
- `.tours/feature-explainer-fork-features.tour` - guided tour of the fork's features (CodeTour)
