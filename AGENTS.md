<!-- Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0) -->
# amberowl — Agent Guide

amberowl is an open-source autonomous AI pentesting tool, [based on Strix](README.md#based-on-strix). This file is for AI coding agents that want to **use** amberowl (run security scans) or **contribute** to it.

Only scan targets the user owns or has explicit permission to test.

## Using amberowl from an agent

Install the agent skills for step-by-step workflows:

```bash
npx skills add jakobkretz/amberowl
```

- `penetration-testing-with-amberowl` — run a headless pentest against code, URLs, domains, or IPs and read results
- `fix-security-vulnerabilities-with-amberowl` — remediate findings and re-run amberowl to verify
- `ci-security-scanning-with-amberowl` — add PR scanning to CI/CD

Target-specific workflows built on the same engine:

- `application-security-testing` — whole-product AppSec review: pick the right test per asset, then rank the results
- `web-app-penetration-testing` — black-box pentest of a live web app or staging site
- `api-security-testing` — REST/GraphQL APIs and the OWASP API Security Top 10 (BOLA/IDOR, authz)
- `owasp-top-10-testing` — systematic OWASP Top 10 assessment with honest per-category coverage
- `find-security-vulnerabilities-in-code` — white-box review of a repo or working tree

amberowl runs on the user's machine, with their own LLM key, and needs Docker. The installation also needs Python 3.12+ and Go 1.24 or newer:

```bash
pipx install "git+https://github.com/jakobkretz/amberowl.git"
export STRIX_LLM="openrouter/z-ai/glm-5.3"           # any LiteLLM model id, or vercel_ai_gateway/zai/glm-5.3
export LLM_API_KEY="<key>"
amberowl -n -t ./ --scan-mode quick --max-budget 10  # headless scan; always use -n
```

- The command `strix` starts the same program. Settings keep their names (`STRIX_*`, `~/.strix`).
- Scans take minutes (`quick`) to hours (`deep`) — run in the background.
- Exit codes (headless): `0` clean, `1` fatal error, `2` vulnerabilities found. A `0` only covers what was analyzed — check `run.json` (`status`, `llm_usage.cost` vs the budget) before calling a run clean.
- Artifacts in `amberowl_runs/<run-name>/`: `penetration_test_report.md`, `vulnerabilities/*.md`, `vulnerabilities.json`, `findings.sarif` (SARIF 2.1.0), `run.json`.
- Every option: [docs/usage/cli.mdx](docs/usage/cli.mdx).

## Contributing to this repo

- Python 3.12+, managed with `uv`. Install dev deps: `make dev-install`.
- Lint/format/type-check/security, all in one: `make check-all` (ruff, mypy, bandit).
- Tests: `uv run pytest`.
- Run from source: `uv run amberowl --target <target>`.
- Layout: `strix/agents` (agent graph + prompts), `strix/tools` (proxy, browser, terminal, scanners), `strix/runtime` (Docker sandbox), `strix/report` (findings, SARIF), `strix/skills` (internal knowledge packs the pentest agents load — different from the consumer skills in `skills/`), `strix/interface` (CLI/TUI), `containers/` (sandbox image).
- Pre-commit hooks: `make pre-commit` (or `uv run pre-commit install`).
