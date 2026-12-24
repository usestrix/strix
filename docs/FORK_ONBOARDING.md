# Onboarding Guide: amberowl

## Overview

Strix is an autonomous AI pentesting tool: a graph of LLM agents tests web apps, APIs and code from inside a Docker sandbox and writes evidence-backed reports. amberowl (`jakobkretz/amberowl`) is a fork that keeps upstream's engine and adds hard scope enforcement, secret handling that keeps credentials away from the model, broader test coverage, richer reports and its own sandbox image. Hard scope and auth profiles are opt-in; the other changes in the table below are on by default.

For a guided walk through the fork's code, open `.tours/feature-explainer-fork-features.tour` with the CodeTour extension. Module maps are in `docs/CODEMAPS/`.

## Tech Stack

| Layer | Technology | Version |
|-------|-----------|---------|
| Language | Python | >= 3.12 (CI: 3.12 and 3.14) |
| Agent runtime | OpenAI Agents SDK with LiteLLM | `openai-agents` 0.19.x, LiteLLM pinned in `pyproject.toml` |
| Sandbox | Docker, Kali-based image with amberowl's recording proxy | `amberowl-sandbox:1.4.2-fork.10`, built on your computer from the upstream image pinned by digest ([ADR-0031](adr/0031-sandbox-image-built-on-the-users-computer.md)) |
| Prompts | Jinja templates + Markdown skills | `strix/agents/prompts/`, `strix/skills/` |
| TUI / viewer | Go (Bubble Tea) / React | `strix/interface/tui`, `strix/interface/viewer` |
| Tooling | uv, ruff, mypy, pyright, bandit, pytest | `make check-all`, `uv run pytest` |
| CI | GitHub Actions | `ci.yml`, `binary.yml`, `sandbox-fork.yml`, `workflows.yml` |

## Architecture

```
CLI (strix/interface)          parses flags, builds the scan config
  -> runner (strix/core)       starts the sandbox, the root agent, the run record
    -> agents (strix/agents)   root agent + subagents, prompts, tool wiring
      -> tools (strix/tools)   proxy/replay, shell, browser, coverage, reporting ...
        -> runtime (strix/runtime)  Docker sandbox, recording proxy, scope warden
  -> report (strix/report)     Markdown, HTML, SARIF, DOCX, run.json
```

## Key Entry Points

- **CLI**: `strix/interface/main.py` (`main`), flags in `strix/interface/cli_args.py`, config assembly in `strix/interface/scan_setup.py`
- **Scan run**: `strix/core/runner.py` (`run_strix_scan`)
- **Agent construction**: `strix/agents/factory.py`, prompt rendering in `strix/agents/prompt.py`
- **Sandbox start**: `strix/runtime/docker_client.py`, hard-scope warden in `strix/runtime/scope_warden.py`
- **Reporting**: `strix/tools/reporting/tool.py` (what agents file), `strix/report/` (what gets written)
- **Settings and env vars**: `strix/config/settings.py`
- **Version**: `strix/amberowl_version.py`, with a copy in `strix/fork_version.py` for installations of 1.49.0 and older ([ADR-0042](adr/0042-the-version-file-can-be-renamed.md))
- **Name shown to users** (amberowl; packages and variables keep `strix`): `strix/interface/branding.py`

## Directory Map

```
strix/agents/     agent factory, Jinja system prompt
strix/core/       scan runner, scope policy, secret vault, found secrets, retest, OAST, traffic
strix/tools/      tools the agents call (one package per tool family)
strix/runtime/    Docker sandbox, proxy environment, scope warden
strix/report/     report writers, CVSS, dedupe, attack chains, compliance mapping
strix/skills/     knowledge packs the pentest agents load at run time
skills/           consumer skills for agents that drive amberowl (not loaded by amberowl itself)
containers/       fork sandbox Dockerfile, build check, warden and gate scripts
benchmarks/       bench_shop (seeded app + scorer) and the A/B runner
docs/             Mintlify user docs; this guide; codemaps
tests/            pytest suite, one file per module (tests/test_<module>.py)
```

## Request Lifecycle

One agent action, from decision to result:

1. The agent calls a tool (for example a replayed HTTP request) with placeholders such as `{{secret:admin.password}}` instead of credentials.
2. Under `--hard-scope`, `request_refusal` in `strix/core/scope_policy.py` checks the target before and after the vault substitutes secrets.
3. The request leaves the sandbox through amberowl's proxy, which records it. Under hard scope, the warden's nftables rules in the sandbox's network namespace allow only in-scope, passage and OAST destinations.
4. The result comes back through `_bound_result` / `_masked` in `strix/agents/factory.py`: newly found secrets are vaulted, vault values are replaced by placeholders, and long output is bounded before it enters the conversation.
5. Evidence stays in the proxy's history ([HTTP Proxy](/tools/proxy)); findings cite those request ids when filed with `create_vulnerability_report`.

## Fork features at a glance

| Feature | Switch | Code |
|---------|--------|------|
| Auth profiles and secret vault | `--auth-profile` | `strix/core/auth_profiles.py`, `strix/core/secrets_vault.py` |
| Found secrets masked | always on | `strix/core/found_secrets.py` |
| No usage data sent, web search without target data | `STRIX_WEB_SEARCH_ALLOW_TARGET` | `strix/telemetry/posthog.py` and `scarf.py` (send nothing), `strix/tools/web_search/tool.py` |
| Hard scope (tools + network) | `--hard-scope`, `--scope-allow`, `--scope-passage` | `strix/core/scope_policy.py`, `strix/runtime/scope_warden.py` |
| Coverage baseline | standard and deep scans, `--check-level topics=on\|off` | `strix/tools/coverage/` |
| Fixed checks without a model | `--checks`, `--check-level`, `--fresh-rules`, `--all-ports` | `strix/core/checks/` |
| Multi-identity and anomaly testing | agent tools | `strix/tools/diff_replay/`, `strix/tools/probe_anomalies/` |
| Retest an earlier run | `--retest` | `strix/core/retest.py` |
| Traffic limits | `--rate-limit` | `strix/core/traffic.py` |
| CVSS 4.0, OWASP/CWE mapping, dedupe, attack chains | default / report options | `strix/report/` |
| Report formats and language | `strix report --format`, `--report-language` | `strix/report/`, `strix/interface/report_cli.py` |
| Lean per-scan prompts | automatic | `strix/agents/prompts/system_prompt.jinja`, `strix/agents/factory.py` |
| Fork sandbox image | `STRIX_SANDBOX_GPU`, `STRIX_DOCKER_SANDBOX_DEVICES` | `containers/Dockerfile.fork` |
| A/B bench | `STRIX_DISABLED_TOOLS` | `benchmarks/` |
| Environment check | `strix doctor` | `strix/interface/doctor.py` |
| Local web GUI (preview), with a start page | `amberowl gui` | `strix/interface/web/` (start page: `setup.py`, start page tiles: `options.py`, test accounts: `profiles.py`, sign-in: `signin.py`, model connection: `connection.py`, `model_check.py`; Bedrock model list: `bedrock_models.py`; findings: `findings.py`; status and notes: `review.py`; report download: `export.py`; leads view: `leads.py`, with `strix/tools/lead_changes.py`; re-test view: `retest.py`; Scans list and earlier scans read-only: `run_list.py`, `past_runs.py` (page: `Runs.tsx`); folder of the scans on the start page: `folders.py` (page: `Folder.tsx`); sign-in pause: `sign_in_again.py`; New scan, each following scan in a fresh process: `next_scan.py`; continue a stored scan from the start page: `continue_run.py`, which the settings note `core/own_runs.py` checks; re-test an earlier scan from the start page: `retest_run.py`), page source in `strix/interface/viewer/frontend/gui/` (findings, notes, leads, re-test and report views: `Findings.tsx`, `Notes.tsx`, `Leads.tsx`, `Retest.tsx`, `Report.tsx`; sign-in card: `SignIn.tsx`; start page tiles: `Options.tsx`) |

## Conventions

- **Files and names**: snake_case modules; one package per tool family under `strix/tools/<family>/`, with `tools.py` as the agent-facing side and `engine.py` where the logic is large.
- **Errors**: tools answer with refusals the agent can read rather than raising; setup problems that would weaken a guarantee stop the scan (fail closed, for example a warden that does not start).
- **Tests**: pytest; `tests/test_branding.py` checks that no server address is back in the code and that nothing is sent. `tests/test_web_page.py` drives the built page in an installed Chrome (skipped without one).
- **Commits**: Conventional Commits (`feat(scope): ...`, `fix(report): ...`, `chore: ...`) with a plain-language subject.
- **Branches and PRs**: one feature per branch and PR; upstream syncs land as merge commits so upstream stays an ancestor. Every PR updates README and docs for new flags and env vars, but leaves `VERSION` alone.
- **Releases**: a release bundles several merged changes and is one bump of `VERSION` and its copy; the merge to `main` publishes `amberowl-v<version>` automatically ([ADR-0011](adr/0011-fork-releases-tagged-fork-v.md), [ADR-0045](adr/0045-releases-tagged-amberowl-v.md)). Patch for fixes, minor for features, major for breaking changes to reports or the CLI. Tests, CI and docs alone get no release; security fixes and serious bugs are released at once. `amberowl --update` compares versions, so package installs hear of a change only with its release.
- **Before pushing**: ruff, mypy, bandit, pyright on changed files, targeted tests and the full suite.
- **Changed upstream files**: `python scripts/file_notices.py` puts the licence notice into every file of upstream that the fork changed (needs `git fetch upstream main`). Files that cannot carry a comment, such as JSON and images, are named in `NOTICE` by hand. `tests/test_file_notices.py` finds missing ones. A new file that takes over code from Strix says "Contains code from Strix" at the top.
- **README**: `README.md` is amberowl's own (highlights, authorized use, changed areas, quick install, first steps, feature details). "Based on Strix" and "License and Modifications" name the original, its copyright and what was changed; the README of Strix is not repeated. New features go into the README, and into `NOTICE` when they change a new area. The banner is `docs/images/fork-banner-{dark,light}.svg`; earlier designs are in `docs/images/banner-archive/` under the same file names, so copying a pair back restores it.
- **Decisions**: hard-to-reverse choices (scope, secrets, reporting, prompts) are recorded in [`docs/adr/`](adr/README.md) with the alternatives that were rejected. Read the matching record before changing one of them; replace it with a new record rather than editing history.

## Common Tasks

- **Install dev deps**: `make dev-install`
- **Run from source**: `uv run strix -n -t <target> --scan-mode quick --max-budget 10`
- **Install the fork as a command** (beside an upstream install): `pipx install --editable --suffix=-dev . --force`, then `strix-dev`
- **All static checks**: `make check-all`
- **Tests**: `uv run pytest`
- **Build the sandbox image locally**: `docker build -f containers/Dockerfile.fork .`
- **Build it on amberowl's own base** (not used by scans yet, [ADR-0047](adr/0047-own-base-image.md)): the two commands at the top of `containers/Dockerfile.base`
- **A/B bench, plan only**: `uv run python -m benchmarks.run_bench --variants full,baseline --dry-run`

## Where to Look

| I want to... | Look at... |
|--------------|-----------|
| Add a CLI flag | `strix/interface/cli_args.py`, then `scan_setup.py` |
| Change which scans can continue, or the scan lock | `strix/interface/web/continue_run.py` (start page), `strix/core/own_runs.py` (settings note) and `strix/core/run_lock.py` (one process per scan) |
| Change which scans can be re-tested from the page | `strix/interface/web/retest_run.py` (start page), with the same settings note in `continue_run.py` (`own_run`) |
| Add an agent tool | `strix/tools/<family>/tools.py`, wiring in `strix/agents/factory.py` |
| Change agent guidance | `strix/agents/prompts/system_prompt.jinja` or a skill in `strix/skills/` |
| Change scope rules | `strix/core/scope_policy.py` (tools), `strix/runtime/scope_warden.py` (network) |
| Change a text of the page | `strix/interface/viewer/frontend/gui/texts.json`, or the component if it is not there, then `npm run build` in `strix/interface/viewer/frontend` (the page is built from it; `tests/test_web_page_contract.py` notices when it was forgotten) |
| Add a command the page sends | `COMMANDS` in `strix/interface/web/client.py`, and the page; `tests/test_web_page_contract.py` compares them |
| Change secret handling | `strix/core/secrets_vault.py`, `strix/core/found_secrets.py` |
| Change report output | `strix/report/` |
| Change the web GUI | Page: `strix/interface/viewer/frontend/gui/` (then `make viewer`, which rebuilds and commits `web/static/`). Server and client: `strix/interface/web/`. Notes and reports: `web/review.py`, `web/export.py` (notes live in `~/.strix/reviews/`, not in the run folder). Shared session: `strix/interface/tui/runtime.py` (`ScanSession`) |
| Add a sandbox tool | `containers/Dockerfile.fork` and `containers/fork-check.sh` |
| Add a test | `tests/test_<module>.py` |
