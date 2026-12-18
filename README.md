<p align="center">
  <a href="https://strix.ai/">
    <img src="https://github.com/usestrix/.github/raw/main/imgs/cover.png" alt="Strix Banner" width="100%">
  </a>
</p>

<div align="center">

# Strix

### The open-source AI pentesting tool. Autonomous AI hackers that find and fix your app’s vulnerabilities.

<br/>


<a href="https://docs.strix.ai"><img src="https://img.shields.io/badge/Docs-docs.strix.ai-2b9246?style=for-the-badge&logo=gitbook&logoColor=white" alt="Docs"></a>
<a href="https://strix.ai"><img src="https://img.shields.io/badge/Website-strix.ai-f0f0f0?style=for-the-badge&logoColor=000000" alt="Website"></a>
[![](https://dcbadge.limes.pink/api/server/strix-ai)](https://discord.gg/strix-ai)

<a href="https://app.strix.ai?utm_source=github&utm_medium=readme&utm_content=badge_cloud"><img src="https://img.shields.io/badge/Strix%20Cloud-app.strix.ai-2b9246?style=for-the-badge&logoColor=white" alt="Strix Cloud"></a>
<a href="https://strix.ai/demo?utm_source=github&utm_medium=readme&utm_content=badge_demo"><img src="https://img.shields.io/badge/Try%20Strix%20Enterprise-555555?style=for-the-badge&logoColor=white" alt="Try Strix Enterprise"></a>

<a href="https://github.com/usestrix/strix"><img src="https://img.shields.io/github/stars/usestrix/strix?style=flat-square" alt="GitHub Stars"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-3b82f6?style=flat-square" alt="License"></a>
<a href="https://pypi.org/project/strix-agent/"><img src="https://img.shields.io/pypi/v/strix-agent?style=flat-square" alt="PyPI Version"></a>


<a href="https://discord.gg/strix-ai"><img src="https://github.com/usestrix/.github/raw/main/imgs/Discord.png" height="40" alt="Join Discord"></a>
<a href="https://x.com/strix_ai"><img src="https://github.com/usestrix/.github/raw/main/imgs/X.png" height="40" alt="Follow on X"></a>


<a href="https://trendshift.io/repositories/15362?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-15362" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/15362/weekly" alt="usestrix%2Fstrix | Trendshift" width="250" height="55"/></a>
<a href="https://trendshift.io/repositories/15362" target="_blank"><img src="https://trendshift.io/api/badge/repositories/15362" alt="usestrix/strix | Trendshift" width="250" height="55"/></a>

</div>


> [!TIP]
> **New!** Strix integrates seamlessly with GitHub Actions and CI/CD pipelines. Automatically scan for vulnerabilities on every pull request and block insecure code before it reaches production - [Get started with no setup required](https://app.strix.ai?utm_source=github&utm_medium=readme&utm_content=tip_ci).

---


## Strix Overview

Strix are autonomous AI penetration testing agents that act just like real hackers - they run your code dynamically, find vulnerabilities, and validate them through actual proofs-of-concept. Built for developers and security teams who need fast, accurate security testing without the overhead of manual pentesting or the false positives of static analysis tools.

**Key Capabilities:**

- **Full pentesting toolkit** - reconnaissance, exploitation, and validation out of the box
- **Multi-agent orchestration** - teams of AI pentesters that collaborate and scale
- **Real exploit validation** - working PoCs, not false positives like legacy vulnerability scanners
- **Developer‑first CLI** - actionable findings with remediation guidance
- **Auto‑fix & reporting** - generate patches and compliance-ready pentest reports


<br>


<div align="center">
  <a href="https://strix.ai">
    <img src=".github/screenshot.png" alt="Strix Demo" width="1000" style="border-radius: 16px;">
  </a>
</div>


## Use Cases

- **Application Security Testing** - Detect and validate critical vulnerabilities in your applications
- **Rapid Penetration Testing** - Get penetration tests done in hours, not weeks, with compliance reports
- **Bug Bounty Automation** - Automate bug bounty research and generate PoCs for faster reporting
- **CI/CD Integration** - Run tests in CI/CD to block vulnerabilities before reaching production

## 🚀 Quick Start

**Prerequisites:**
- Docker (running)
- An LLM API key from any [supported provider](https://docs.strix.ai/llm-providers/overview) (OpenAI, Anthropic, Google, etc.)

### Installation & First Scan

```bash
# Install Strix
curl -sSL https://strix.ai/install | bash

# Configure your AI provider
export STRIX_LLM="vercel_ai_gateway/zai/glm-5.3"   # Vercel AI Gateway
# export STRIX_LLM="openrouter/z-ai/glm-5.3"       # OpenRouter
export LLM_API_KEY="your-api-key"

# Run your first security assessment
strix --target ./app-directory
```

> [!NOTE]
> First run automatically pulls the sandbox Docker image. Results are saved to `strix_runs/<run-name>`

### Updating

```bash
# Self-update the standalone binary to the latest release
strix --update

# ...or re-run the installer
curl -sSL https://strix.ai/install | bash
```

Installed with pipx, uv, or pip? `strix --update` prints the matching upgrade command instead (`pipx upgrade strix-agent`, `uv tool upgrade strix-agent`, `pip install --upgrade strix-agent`). Strix also shows a notice with the right command when a new version is available.

---

## Ways to Run Strix

- **Open Source** - free, runs locally with Docker and your own LLM key. [Quick Start](https://docs.strix.ai/quickstart)
- **Strix Cloud** - no setup, validated findings, one-click autofix, and PR reviews. [Run a pentest →](https://app.strix.ai?intent=pentest&utm_source=github&utm_medium=readme&utm_content=table_cloud)
- **Enterprise** - SSO, compliance-ready reports, VPC or self-hosted deployment. [Try Strix Enterprise →](https://strix.ai/demo?utm_source=github&utm_medium=readme&utm_content=table_demo)

---

## ☁️ Strix Cloud

Try the Strix full-stack penetration testing platform at **[app.strix.ai](https://app.strix.ai?utm_source=github&utm_medium=readme&utm_content=cloud_heading)** - sign up for free, connect your repos and domains, and launch a pentest in minutes.

- **Validated findings with PoCs** - every vulnerability includes a working proof-of-concept exploit and reproduction steps
- **One-click autofix** - AI-generated security patches as ready-to-merge pull requests
- **Continuous pentesting** - always-on vulnerability scanning that keeps pace with your deployments
- **DevSecOps integrations** - GitHub, GitLab, Bitbucket, Slack, Jira, Linear, and CI/CD pipelines
- **Continuous learning** - AI that builds on past findings, adapts to your codebase, and reduces false positives over time

[**Run a pentest →**](https://app.strix.ai?intent=pentest&utm_source=github&utm_medium=readme&utm_content=cloud_cta)

## 🏢 Enterprise

Get the same Strix experience with enterprise-grade controls: SSO (SAML/OIDC), custom compliance-ready penetration testing reports (SOC 2, ISO 27001, PCI DSS), dedicated support and SLA, custom deployment options (VPC or self-hosted), BYOK model support, and tailored AI pentesting agents optimized for your environment.

[**Try Strix Enterprise →**](https://strix.ai/demo?utm_source=github&utm_medium=readme&utm_content=enterprise_cta)

---

## 🤖 Use Strix from Your Coding Agent

Strix is agent-ready. Give Claude Code, Cursor, Codex, or any [SKILL.md-compatible](https://agentskills.io) agent the ability to run pentests, fix findings, and set up CI scanning:

```bash
npx skills add usestrix/strix
```

This installs nine skills for running pentests, fixing findings, and CI scanning, against code, web apps, APIs, and the OWASP Top 10. Agents can use the local CLI or the managed cloud with the same engine.

See [`AGENTS.md`](AGENTS.md) for the quick reference, [docs.strix.ai/llms.txt](https://docs.strix.ai/llms.txt) for the CLI, and [docs.app.strix.ai](https://docs.app.strix.ai) for the API.

---

## ✨ Features

### Agentic Pentesting Tools

Strix agents come equipped with a comprehensive offensive security toolkit - the same tools used by professional penetration testers and ethical hackers:

- **HTTP Interception Proxy** - Full request/response manipulation and analysis with Caido
- **Browser Exploitation** - Automated browser for testing XSS, CSRF, clickjacking, and auth bypass flows
- **Shell & Command Execution** - Interactive terminal for exploit development and post-exploitation
- **Custom Exploit Runtime** - Python sandbox for writing and validating proof-of-concept exploits
- **Reconnaissance & OSINT** - Automated attack surface mapping, subdomain enumeration, and fingerprinting
- **Static & Dynamic Code Analysis** - SAST + DAST capabilities for comprehensive application security testing
- **Vulnerability Knowledge Base** - Structured findings with CVSS scoring and OWASP classification

### Comprehensive Vulnerability Scanner

Strix identifies, validates, and exploits a wide range of security vulnerabilities across the OWASP Top 10 and beyond:

- **Broken Access Control** - IDOR, privilege escalation, auth bypass
- **Injection Attacks** - SQL injection, NoSQL injection, OS command injection, SSTI
- **Server-Side Vulnerabilities** - SSRF, XXE, insecure deserialization, RCE
- **Client-Side Attacks** - XSS (stored/reflected/DOM), prototype pollution, CSRF
- **Business Logic Flaws** - Race conditions, payment manipulation, workflow bypass
- **Authentication & Session** - JWT attacks, session fixation, credential stuffing vectors
- **Infrastructure & Cloud** - Misconfigurations, exposed services, cloud security issues
- **API Security** - Broken authentication, mass assignment, rate limiting bypass

### Deeper Testing

- **Multi-Identity Authorization Testing** - `diff_replay` replays captured requests as every other identity (and anonymously), compares the response content and flags IDOR/BOLA, with results in `authz_matrix.json`
- **Anomaly Probing** - `probe_anomalies` mutates each input of a captured request (quotes, template markers, type flips, boundaries, duplicates) against a repeated baseline and keeps only signals that reproduce (`anomalies.json`)
- **Business-Logic Invariants** - agents record the app's rules (ownership, role gates, step order, single use, ...) and work through the ways each kind of rule usually breaks (`app_model.json`)
- **Attempt Memory** - agents write down each attempt on an open coverage row (`record_attempt`: what they tried, what happened, what to try next). The attempts stay word for word on the row, come back to the agent after its context is summarized, and reach the next agent that picks the row up, so filtered payloads and failed bypasses are not tried again. A failed attempt never closes a row
- **Target Facts Across Scans** - agents record what the target is built from (framework, server, auth scheme, API style, hosting) with the evidence they saw it in (`record_target_fact`); security verdicts are refused there. A later scan of the same target can read the facts of the latest completed earlier scan, up to 90 days old, with their date (`get_prior_target_facts`), as leads to verify rather than findings. Facts stay in `strix_runs/<run>/.state/target_facts.json` on your machine; nothing is added to the prompt unless an agent asks
- **Attack Chains** - findings record what they give an attacker (`grants`), and the root agent links them into end-to-end attacks with their own severity (`attack_chains.json`)
- **Authenticated Multi-Role Scans** - auth profiles per role, session checks and re-login, TOTP, and a secret vault that keeps credentials away from the model ([see below](#authenticated-testing-credentials-never-reach-the-model)). Agents keep the provided accounts working: deleting an account, changing its password, email or MFA, or revoking its sessions is done on an account they registered themselves, and on a provided account only as the last step. If a provided account is lost anyway, they note it and carry on with their own account instead of reading the failed login as a clean result
- **Out-of-Band Testing** - background interactsh helper with tagged callbacks for blind SSRF, XXE and command injection (self-hosted server via `STRIX_OAST_SERVER`)
- **Race-Condition Testing** - a sandbox helper releases up to 30 copies of a request at the same instant: an HTTP/2 single-packet attack when the server speaks HTTP/2, otherwise HTTP/1.1 last-byte sync. It can race several requests, such as the same action from two accounts. Output groups identical responses without echoing request content; agents confirm a race by the state it changed
- **Machine-Checked Evidence** - a report can cite the callback tags (`oast_tags`) and `diff_replay` requests (`authz_request_ids`) that prove it. The report tool checks each one when the finding is filed: a callback must have arrived, a replay must show another identity, or no login, getting the owner's data. What checks out is listed in the finding as machine-checked evidence, from structured fields only (protocol, source address, time, verdict), and in SARIF. A citation that does not check out never blocks the report; the agent is told and can look again. A verified `diff_replay` citation also adds the replay that proves it to the finding's request ids (if the proxy still has it and the 10-id limit leaves room) and closes the open coverage row `diff_replay` left for that endpoint; a report whose callback tags have not fired yet keeps one open coverage row until an update proves a callback
- **Gentle on Fragile Targets** - `--rate-limit` ceiling and a `target_health` tool that spots 429s, 5xx and WAF blocks so agents back off
- **Extra Skills** - CORS, account takeover, and CI/CD pipeline testing

### Reporting

- **Exports** - self-contained `report.html` on every save; `strix report` writes an encrypted PDF or fills your own Word template
- **Compliance Mapping** - findings mapped by CWE to OWASP Top 10 (2021) and CWE Top 25 (2024) in `compliance.json` and the report
- **CVSS 4.0** - optional CVSS 4.0 vector next to the CVSS 3.1 rating
- **Root-Cause Merging** - the same flaw at several endpoints becomes one finding with all affected locations, not many reports
- **CVSS 4.0 or 3.1** - findings are rated with CVSS 4.0 by default (`--cvss-version 3.1` to switch); the score is computed from the vector, and each metric carries the reason it was chosen
- **Report Language** - `--report-language German` (or `de`, `fr`, `pt-BR`, ...) writes findings and the summary in that language
- **Re-Tests** - `--retest` checks the findings of an earlier run and marks each `fixed`, `still_vulnerable`, `not_reproducible` or `inconclusive`

### Graph of Agents (Multi-Agent Pentesting)

Advanced multi-agent orchestration for comprehensive automated penetration testing:

- **Distributed Pentesting** - Specialized AI agents for recon, exploitation, and post-exploitation
- **Scalable Security Testing** - Parallel execution across multiple targets for fast, comprehensive coverage
- **Dynamic Coordination** - Agents share discoveries, chain vulnerabilities, and collaborate like a red team
- **Engagement brief for every agent** - Your instructions sit verbatim in every agent's system prompt, sub-agents included, and survive long scans. Facts about the target (roles, critical flows, business rules, worst outcomes) feed the threat model, invariants and severity; see [what to write](docs/usage/instructions.mdx#what-to-write), with [questions to ask the client](docs/usage/instructions.mdx#questions-to-ask-the-client) and a [prompt that drafts the brief from documents](docs/usage/instructions.mdx#drafting-a-brief-from-documents). Strix prints a note at start when the instructions pass about 12,000 characters, since every agent pays for them (once per agent with prompt caching, every turn without)
- **Lean, cache-friendly prompts** - Each agent gets only the instructions its scan can use: the CVSS version you rate with, white-box guidance only when source code is in scope (a local directory or a cloned repository), and MCP tools only when MCP connections are configured. Every agent of a scan shares the same prompt prefix, so the provider's prompt cache serves it

---

## 🖥️ Local Web Viewer

Every scan writes its results to disk as it runs. Bring them up in a local dashboard with a single command:

```bash
# Open the most recent run
strix view

# ...or open a specific run by name
strix view my-run-name

# Expose the viewer on all IPv4 interfaces at a fixed port
strix view --host 0.0.0.0 --port 8080 --no-open
```

The dashboard shows the findings, a live map of the agent team, and past runs. Nothing leaves your machine, and the UI ships prebuilt. `strix view` binds to `127.0.0.1` and prints a tokened link that grants access to the run, so share it carefully.

See the [viewer documentation](https://docs.strix.ai/usage/viewer) for the options and for reaching the viewer from another machine.

---

## Usage Examples

### Basic Usage

```bash
# Scan a local codebase
strix --target ./app-directory

# Security review of a GitHub repository
strix --target https://github.com/org/repo

# Black-box web application assessment
strix --target https://your-app.com
```

### API Testing (OpenAPI / Swagger / Postman)

Point Strix at an API contract and it tests every declared endpoint instead of
having to discover them by crawling. Pair the spec with the live base URL so the
agent knows where to send traffic:

```bash
# OpenAPI / Swagger file, Postman export, or a live collection by id
strix --target ./openapi.yaml --target https://api.your-app.com
strix --target postman://<collection-uuid> --target https://api.your-app.com
```


### Advanced Testing Scenarios

```bash
# Grey-box authenticated testing (credentials stay local, see below)
strix --target https://your-app.com --auth-profile ./auth-profiles.yaml

# Multi-target testing (source code + deployed app)
strix -t https://github.com/org/app -t https://your-app.com

# Targets from a file, one target per non-empty, non-comment line
strix --target-list ./targets.txt
```

See the [CLI reference](https://docs.strix.ai/usage/cli) for every option, including scan modes, diff scope, instruction files, and budgets.

### Authenticated Testing: Credentials Never Reach the Model

Don't write passwords or API keys into `--instruction` or an instruction file: that text is sent to your LLM provider as-is. Give credentials to Strix instead. Agents then only see placeholders such as `{{secret:admin.password}}`, and Strix swaps in the real value locally, by plain string replacement, right before a command runs or a request is sent. Everything that comes back (tool output, reports, `run.json`, logs) is masked again, and a final check scrubs every request to the model.

**Test accounts:** describe them in an auth profile file. Use `*_env` to keep the secrets out of the file:

```yaml
# auth-profiles.yaml
profiles:
  - name: admin
    role: administrator
    login_url: https://your-app.com/login
    username: qa.admin@example.com
    password_env: STRIX_ADMIN_PASSWORD   # read from the environment
    totp_secret_env: STRIX_ADMIN_TOTP    # optional, base32 TOTP seed
  - name: user
    role: regular user
    username: qa.user@example.com
    password_env: STRIX_USER_PASSWORD
```

```bash
export STRIX_ADMIN_PASSWORD=... STRIX_ADMIN_TOTP=... STRIX_USER_PASSWORD=...
strix --target https://your-app.com --auth-profile ./auth-profiles.yaml
```

Agents receive `{{secret:admin.password}}`, `{{totp:admin}}` (a fresh code each time), `{{secret:<profile>.header.<Name>}}` and `{{secret:<profile>.cookie.<name>}}`. With two or more roles, Strix also tests authorization between them (IDOR, privilege escalation).

**Single secrets** such as API keys: pass them with `--secret NAME=env:VAR` (or `NAME=file:PATH`) and refer to them as `{{secret:NAME}}`:

```bash
export STAGING_API_KEY=...
strix --target https://staging.your-app.com --secret api_key=env:STAGING_API_KEY \
  --instruction "Send the API key {{secret:api_key}} in the X-Api-Key header."
```

A value written directly on the command line is rejected, so it never ends up in your shell history. Values live in memory only: export the variables again before `--resume`. A registered value that also appears in your instructions is replaced with its placeholder before the scan starts.

**Secrets found in the target** (private keys, cloud and API tokens, database URL passwords, signing secrets) are vaulted the same way the moment a tool output shows them: agents see `{{secret:found.<kind>.<n>}}`, can still use the value against in-scope targets, and reports show only the kind and a fingerprint.

> This protects your credentials from the model provider. It is not a defence against an agent that deliberately re-encodes a value, and session tokens the target issues during the test are not masked yet. Use dedicated test accounts. Details: [Auth profiles and secrets](docs/usage/instructions.mdx#secrets).

### Re-Tests, Rate Limits and Report Language

```bash
# Re-test the findings of an earlier run after a fix (uses that run's targets)
strix --retest strix_runs/<run-name>

# Fragile or production system: at most 5 requests per second
strix --target https://your-app.com --rate-limit 5

# Findings and summary in German
strix --target https://your-app.com --report-language German
```

### Hard Scope and Data Egress

By default scope is advisory, as in upstream Strix: the targets are the starting point and agents are told to stay on them. For engagements with a strict scope, turn on `--hard-scope`:

```bash
# Only shop.example.com, its API subdomains and one internal port may be tested;
# the SSO it redirects to may be visited to log in, never tested
strix --target https://shop.example.com --hard-scope \
  --scope-allow '*.api.example.com,10.0.0.0/24:8443' \
  --scope-passage login.idp.example.net
```

- The request tools (`repeat_request`, `diff_replay`, anomaly probing) refuse every host outside the targets and `--scope-allow`. Patterns: `host`, `*.example.com` (subdomains), `host:8443` (one port), `10.0.0.0/24`, `[2001:db8::1]:443`. A target host is in scope on every port; hosts an API spec declares as servers join the scope too.
- `--scope-passage` hosts (identity providers, SSO) may be opened in the browser to sign in. The request tools refuse them and agents are told never to test them.
- Stored and found secrets are not filled into requests for other hosts, nor into shell commands whose URLs name other hosts.
- **The network enforces it too**, so no shell tool can get around it: the sandbox runs without `NET_ADMIN`/`NET_RAW` (even root in it cannot change firewall rules, send raw packets or open a tunnel), and a small warden container in the sandbox's network namespace drops every connection outside the scope. In-scope names are resolved by the warden, so rotating CDN addresses and wildcard subdomains keep working; a name that suddenly resolves to a private or link-local address (cloud metadata, your LAN) is refused unless you allowed that address. Passage hosts are reachable on ports 80/443 at a browsing rate. The OAST server stays reachable for blind-callback detection.
- Refused connections land in `run.json` under `scope.blocked`, with the host name a tool asked for, so you can see what a scan needed and widen the scope next time.
- `--resume` keeps a hard scope hard. Without `--hard-scope` nothing changes.

Limits under hard scope: raw-socket scans do not work (agents use `nmap -sT` and `naabu -s c`; `masscan` and SYN scans fail), VPN tunnels in the sandbox, FUSE mounts and an upstream proxy are refused, it needs the Docker runtime and the fork sandbox image `1.4.2-fork.2` or newer, JavaScript or assets from third-party CDNs load only if you allow those hosts, DNS lookups still go to your resolver (so DNS tunnelling stays possible), and the host kernel needs nftables concatenated sets (Linux 5.6+, which Docker Desktop and WSL2 have). An exact host rule also opens its subdomains at the network level (the request tools still check the exact host), and allowing a host on a shared CDN address opens that address.

What leaves your machine, by default:

| Traffic | Default |
| --- | --- |
| Prompts to your LLM provider | needed; credentials and found secrets are masked |
| Usage telemetry (PostHog/Scarf) | **off**; `STRIX_TELEMETRY=1` opts in |
| Web search (Perplexity/Exa) | only questions that name no target host or IP; `STRIX_WEB_SEARCH_ALLOW_TARGET=true` for OSINT work |
| OAST callbacks | public interactsh server by default; a callback carries what the payload puts in it, so self-host with `STRIX_OAST_SERVER` for real engagements |
| trufflehog | never verifies found keys against vendor APIs |

Every setting named here and the other user-facing environment variables are listed in the [configuration reference](docs/advanced/configuration.mdx).

### Sandbox Image and Password Cracking

The sandbox image is `ghcr.io/jakobkretz/strix-sandbox` (`STRIX_IMAGE` overrides it): the upstream image plus SecLists, rockyou, exiftool, john (jumbo), hashcat and testssl.sh, with every tool that upstream pulls unpinned locked to a checked version. hashcat runs on the CPU; to give it an NVIDIA GPU, install the NVIDIA Container Toolkit and set:

```bash
export STRIX_SANDBOX_GPU=nvidia   # falls back to the CPU with a warning when no toolkit is found
```

### Reports & Exports

Every run directory under `strix_runs/<run-name>/` holds:

| File | Content |
| --- | --- |
| `penetration_test_report.md`, `report.html` | Full report; the HTML is self-contained |
| `vulnerabilities.json`, `vulnerabilities/*.md` | Findings with PoCs and CVSS 4.0 (`--cvss-version 3.1` to switch); dependency CVEs stay informational until an exploit proves them |
| `findings.sarif` | SARIF 2.1.0 for code-scanning UIs |
| `compliance.json` | OWASP Top 10 / CWE Top 25 mapping |
| `attack_chains.json` | Findings linked into end-to-end attacks |
| `authz_matrix.json`, `anomalies.json`, `app_model.json` | Results of authorization testing, anomaly probing and business-logic invariants |
| `retest.json` | Verdicts of a `--retest` run |
| `run.json` | Run metadata: status, cost, configuration |

```bash
strix report                                   # latest run as HTML
strix report my-run --format pdf               # AES-256 encrypted PDF, password printed once
strix report my-run --format docx --template ./our-template.docx   # fill your own Word template
```

See [Word templates](docs/usage/docx-templates.mdx) for the fields a template can use.

### Headless Mode

Run Strix programmatically without interactive UI using the `-n/--non-interactive` flag - perfect for servers and automated jobs. The CLI prints real-time vulnerability findings and the final report before exiting. Exits with non-zero code when vulnerabilities are found.

```bash
strix -n --target https://your-app.com
```

### CI/CD (GitHub Actions)

Strix can be added to your pipeline to run a security test on pull requests with a lightweight GitHub Actions workflow:

```yaml
name: strix-penetration-test

on:
  pull_request:

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - name: Install Strix
        run: curl -sSL https://strix.ai/install | bash

      - name: Run Strix
        env:
          STRIX_LLM: ${{ secrets.STRIX_LLM }}
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}

        run: strix -n -t ./ --scan-mode quick
```

> [!TIP]
> In CI pull request runs, Strix automatically scopes quick reviews to changed files, which is why the
> checkout above fetches full history. See the
> [CI/CD documentation](https://docs.strix.ai/integrations/github-actions) for the details.

### Configuration

```bash
export STRIX_LLM="vercel_ai_gateway/zai/glm-5.3"   # Vercel AI Gateway
# export STRIX_LLM="openrouter/z-ai/glm-5.3"       # OpenRouter
export LLM_API_KEY="your-api-key"

# Optional
export LLM_API_BASE="your-api-base-url"  # if using a local model, e.g. Ollama, LMStudio
```

> [!NOTE]
> Strix automatically saves your configuration to `~/.strix/cli-config.json`, so you don't have to re-enter it on every run.
> See the [configuration reference](docs/advanced/configuration.mdx) for every user-facing environment variable.

#### Sign in with a ChatGPT subscription

Instead of a metered API key, you can run Strix on your ChatGPT Plus/Pro subscription:

```bash
strix auth login chatgpt             # sign in with your ChatGPT account
export STRIX_LLM="chatgpt/gpt-5.4"   # chatgpt/<model> runs on the subscription
strix auth status                    # show the active sign-in, or logout to forget it
```

#### Use the managed platform: `strix cloud`

Run scans on [app.strix.ai](https://app.strix.ai) from the terminal, without Docker or an LLM key:

```bash
strix cloud login                                  # browser sign-in, one credential per install
strix cloud scans start --source . --yes --wait    # scan local code, approving the upload
strix cloud scans start --engagement-type live_test --domain-ids <uuid> --wait
strix cloud vulns list --severity critical
```

Every [REST API](https://docs.app.strix.ai) operation has a matching `strix cloud <resource> <verb>` command. Run `strix cloud` to list the resources, and add `help` to a resource to list its verbs. Output is JSON when stdout is not a terminal or when you pass `--json`. Binary downloads are the exception: redirect the raw bytes, or combine `--output FILE --json` for download metadata.

See the [cloud CLI documentation](https://docs.strix.ai/cloud/cli) for scopes, workspaces, billing, and source-upload options.

#### Connect your own MCP servers

Strix can connect to Model Context Protocol (MCP) servers you list and expose their tools to the agent during a run. Create `~/.strix/mcp-servers.json` with a JSON list of local `stdio` servers or remote `http` servers:

```json
[
  {
    "name": "github",
    "transport": "http",
    "url": "https://api.githubcopilot.com/mcp/",
    "auth": { "kind": "bearer", "token": "your-token" },
    "allowed_tools": ["list_issues"]
  }
]
```

Each server's tools are namespaced by `name`, for example `github_list_issues`. See the [MCP documentation](https://docs.strix.ai/integrations/mcp) for the full schema, tool filtering, and `stdio` servers.

**Recommended models for best results:**

- [Z.ai GLM-5.3 on Vercel AI Gateway](https://vercel.com/ai-gateway/models/glm-5.3) - `vercel_ai_gateway/zai/glm-5.3` (recommended)
- [Z.ai GLM-5.3 on OpenRouter](https://openrouter.ai/z-ai/glm-5.3) - `openrouter/z-ai/glm-5.3` (recommended)
- [DeepSeek V4.1 Flash on OpenRouter](https://openrouter.ai/deepseek/deepseek-v4.1-flash-1017) - `openrouter/deepseek/deepseek-v4.1-flash-1017`
- [OpenAI GPT-6.1 Sol](https://openai.com/api/) - `openai/gpt-6.1-sol` (needs [Daybreak](https://openai.com/daybreak/) access)
- [Anthropic Claude Opus 5.5](https://claude.com/platform/api) - `anthropic/claude-opus-5-5` (needs [CVP](https://support.claude.com/en/articles/14604842-cyber-verification-program) access)
- [Google Gemini 4 Argon](https://cloud.google.com/vertex-ai) - `vertex_ai/gemini-4-argon` (needs [Fairwind](https://deepmind.google/fairwind-program/) access)
- [DeepSeek V4 Pro](https://platform.deepseek.com) - `deepseek/deepseek-v4-pro`
- [Moonshot Kimi K3.1 Pro](https://platform.kimi.ai) - `moonshot/kimi-k3.1-pro`

See the [LLM Providers documentation](https://docs.strix.ai/llm-providers/overview) for all supported providers including Vertex AI, Bedrock, Azure, and local models.

## 🧪 Benchmark

`benchmarks/bench_shop` is a small, seeded vulnerable shop with a scorer, so changes to Strix can be measured instead of guessed:

```bash
python -m benchmarks.bench_shop --port 8088                      # start the app
python -m benchmarks.bench_shop.scorer strix_runs/<run-name>     # score a scan of it

# A/B comparison: full toolset vs. agents without the newer tools
python -m benchmarks.run_bench --variants full,baseline --repeats 3 --scan-mode quick --max-budget 4 --batch-budget 30

# Does an engagement brief help? Scans with a client-style brief vs. without
python -m benchmarks.run_bench --variants brief,brief_min,full --compare brief,full --repeats 3 --scan-mode quick --max-budget 4 --batch-budget 45
```

`STRIX_DISABLED_TOOLS` (any of `diff_replay`, `probe_anomalies`, `record_invariant`, `list_invariants`, `record_attempt`, `record_target_fact`, `get_prior_target_facts`) turns individual tools off for such comparisons; the `brief` and `brief_min` variants pass an engagement brief with `--instruction-file`. See [benchmarks/README.md](benchmarks/README.md).

---

## Documentation

Full documentation is available at **[docs.strix.ai](https://docs.strix.ai)** - including detailed guides for usage, CI/CD integrations, skills, and advanced configuration.

## Contributing

We welcome contributions of code, docs, and new skills - check out our [Contributing Guide](https://docs.strix.ai/contributing) to get started or open a [pull request](https://github.com/usestrix/strix/pulls)/[issue](https://github.com/usestrix/strix/issues).

**For contributors to this fork:** start with the [fork onboarding guide](docs/FORK_ONBOARDING.md), then the [module codemaps](docs/CODEMAPS/INDEX.md). For a guided walk through the fork's features, open [`.tours/feature-explainer-fork-features.tour`](.tours/feature-explainer-fork-features.tour) with the CodeTour extension. Why the fork's guarantees are built the way they are is recorded in the [architecture decision records](docs/adr/README.md).

## Join Our Community

Have questions? Found a bug? Want to contribute? **[Join our Discord!](https://discord.gg/strix-ai)**

## Support the Project

**Love Strix?** Give us a ⭐ on GitHub!

## Acknowledgements

Strix builds on the incredible work of open-source projects like [LiteLLM](https://github.com/BerriAI/litellm), [Caido](https://github.com/caido/caido), [Nuclei](https://github.com/projectdiscovery/nuclei), [Playwright](https://github.com/microsoft/playwright), and [Bubble Tea](https://github.com/charmbracelet/bubbletea). Huge thanks to their maintainers!


> [!WARNING]
> **Authorized use only.** Strix actively tests the targets you point it at, so only run it against systems you own or have **explicit, written permission** to test, and stay within the agreed scope. Unauthorized testing is illegal in most jurisdictions.
> You alone are responsible for obtaining authorization and complying with the law. Strix is provided "as is" with no warranty or liability for misuse.

</div>
