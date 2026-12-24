<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/fork-banner-dark.svg">
    <img src="docs/images/fork-banner-light.svg" alt="amberowl: autonomous AI pentesting, finds the bugs scanners miss" width="100%">
  </picture>
</p>

<p align="center">
  autonomous AI pentesting · secrets stay local · scope enforced<br>
  authorization tested across roles · race conditions · attack chains<br>
  evidence checked by machine · client-ready reports
</p>

<p align="center">
  <a href="https://github.com/jakobkretz/amberowl/actions/workflows/ci.yml"><img src="https://github.com/jakobkretz/amberowl/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-0891b2?style=flat" alt="License: Apache 2.0"></a>
  <a href="https://github.com/usestrix/strix"><img src="https://img.shields.io/badge/based%20on-usestrix%2Fstrix-4a5272?style=flat" alt="Based on usestrix/strix"></a>
</p>

> [!IMPORTANT]
> **amberowl is an independent fork of Strix. This is a modified version of [Strix](https://github.com/usestrix/strix)**, the open-source AI pentesting tool by OmniSecure Inc., distributed under the [Apache License 2.0](LICENSE). It is not affiliated with or endorsed by the Strix project, and "Strix" and its logos belong to their owners. The changes made here are summarised in [What this fork changes](#what-this-fork-changes) and in [NOTICE](NOTICE); every individual change is in the git history (`git log --stat upstream/main..main`). The original upstream README follows unchanged [at the end of this page](#upstream-strix-readme).

amberowl runs a team of AI agents that probe your application like a human pentester, validate what they find with real proof-of-concepts and write it up. It keeps everything upstream Strix does and makes it fit for real client engagements: your data stays yours, the scope holds, the agents test deeper, and the report carries proof.

## Highlights

**🔐 Passwords are kept from the model.** Give amberowl your test accounts and API keys; agents only ever see `{{secret:admin.password}}`, and the real value is filled in locally, encoded for where it lands, right before a request leaves or a command runs. Keys the scan *finds* in the target (cloud keys, private keys, tokens) are vaulted the moment they appear, and every report shows only their kind and fingerprint. → [Authenticated testing](#authenticated-testing-credentials-never-reach-the-model)

**🧱 A scope you can sign off on.** `--hard-scope` is enforced twice: the request tools refuse other hosts, and a warden container drops every connection outside the agreed hosts at the network level, so not even a shell command in the sandbox gets out. Your SSO can be visited to log in but is never tested, and `run.json` lists everything that was blocked. → [Hard scope](#hard-scope-and-data-egress)

**👥 Finds the bugs scanners miss: broken authorization.** With two or more accounts, `diff_replay` replays each captured request as every other identity and without a login, compares the content, and builds an authorization matrix of who can read whose data (IDOR/BOLA, privilege escalation). Business-logic rules from your brief, such as "only an approver may approve", are recorded as invariants and tested one by one. → [Deeper testing](#deeper-testing)

**✅ Proof, not prose.** When a finding cites the callback or the authorization replay that proves it, the tool checks it while the finding is filed and adds a *machine-checked evidence* section to the report and to SARIF. A reviewer sees at a glance which findings are proven by the tool. → [Reporting](#reporting)

**⚡ Race conditions and anomalies.** A sandbox helper releases up to 30 copies of a request at the same instant (an HTTP/2 single-packet attack when the server supports it) to catch double redemption, limit bypasses and other races. `probe_anomalies` mutates every input of a captured request against a repeated baseline and keeps only signals that reproduce, so you get leads instead of noise. → [Deeper testing](#deeper-testing)

**🔗 Attack chains.** Each finding records what it gives an attacker, and the root agent links findings into end-to-end attacks with their own severity, such as an information leak that feeds an IDOR that ends in account takeover. → [Deeper testing](#deeper-testing)

**🧯 Considerate with the target.** Agents keep the test accounts you provide working: deleting an account or changing its password happens on an account they registered themselves. `--rate-limit` caps the request rate, and agents back off when the target answers with 429s, 5xx errors or WAF blocks. This lowers the risk of a scan; it does not make testing a live system risk-free. → [Re-tests and rate limits](#re-tests-rate-limits-and-report-language)

**📋 A brief every agent reads.** Your instructions (roles, critical flows, business rules, accounts that must survive) reach every agent word for word, sub-agents included, and survive long scans. A client questionnaire and a prompt that drafts the brief from your documents help you write it. → [Instructions guide](docs/usage/instructions.mdx)

**🧠 Agents that do not go in circles.** Every agent writes down what it tried on an open coverage item, so the next one does not repeat a payload the WAF already blocked. Open items go back to the agents before the scan ends, and anything still open is published as open rather than dropped, and what the target is built from is kept for the next scan of the same target.

**📄 Client-ready output.** CVSS 4.0 with the reason for every metric, OWASP Top 10 and CWE Top 25 mapping, findings in German or any other language, encrypted PDF, your own Word template, and `--retest` to check fixes later. Less noise: the same flaw at several endpoints becomes one finding, and dependency CVEs stay informational until an exploit proves them. → [Reports & exports](#reports--exports)

## What this fork changes

| Area | Change | Details |
| --- | --- | --- |
| Credentials and found secrets | Secret vault with placeholders; found keys vaulted on sight; every report format and every model request masked | [Authenticated testing](#authenticated-testing-credentials-never-reach-the-model), [ADR-0002](docs/adr/0002-secrets-never-reach-the-model.md) |
| Data egress | No usage data is sent; with `LLM_API_BASE` set, model requests and the key go to that address and not to the provider ([exceptions](docs/advanced/configuration.mdx)); web search refuses queries that name a target; skills send only a tag to the OAST server, out-of-band data only to your own (`STRIX_OAST_SERVER`) | [Data egress](#hard-scope-and-data-egress), [ADR-0003](docs/adr/0003-engagement-data-stays-local-by-default.md) |
| Scope | Opt-in `--hard-scope`, enforced in the request tools and by a network warden | [Hard scope](#hard-scope-and-data-egress), [ADR-0004](docs/adr/0004-hard-scope-is-opt-in-and-enforced-at-two-layers.md) |
| Testing depth | Fixed checks without model costs in every scan of a website or source code, `diff_replay`, `probe_anomalies`, invariants, attempt memory, target facts, race helper, attack chains, account-safe multi-role scans | [Deeper testing](#deeper-testing) |
| Engagement brief | Your instructions reach every agent verbatim, sub-agents included | [Instructions guide](docs/usage/instructions.mdx), [ADR-0006](docs/adr/0006-engagement-brief-verbatim-in-every-agent.md) |
| Reporting | Machine-checked evidence, CVSS 4.0 with reasons, compliance mapping, root-cause merging, re-tests, report language, HTML/PDF/Word export | [Reporting](#reporting), [ADR-0005](docs/adr/0005-machine-checked-evidence-never-blocks-a-report.md) |
| Interface | Local web GUI (preview) with a start page for model, targets, scope and brief, and a live view of the scan: activity, chat with agents, findings, approvals, stop and quit | [Local web GUI](#local-web-gui-preview), [ADR-0013](docs/adr/0013-local-web-gui-shares-the-tui-session.md) |
| Sandbox | Image built on your own computer, not published: the upstream image plus wordlists, cracking and metadata tools and fixed rule sets, with pinned versions | [Sandbox image](#sandbox-image-and-password-cracking), [ADR-0031](docs/adr/0031-sandbox-image-built-on-the-users-computer.md) |
| Bench tooling | A seeded test app, a scorer, an A/B runner and switchable tools (`STRIX_DISABLED_TOOLS`) | [Benchmark](#-benchmark) |
| Names and servers | amberowl name in the terminal, help, reports and viewer; no Strix Cloud, no usage data, no e-mail or feedback in the viewer | [Names and servers](#names-and-servers), [ADR-0020](docs/adr/0020-no-strix-name-and-no-strix-servers.md) |
| Updates | The update notice and `amberowl --update` follow this fork (`git pull --ff-only` on `main`), never upstream releases; each version has an `amberowl-v` release to pin to | [Updating the fork](#updating-the-fork) |

### Names and servers

The terminal, `--help`, the reports (PDF, HTML, and the SARIF tool name) and the local viewer say amberowl. amberowl sends no usage data and does not connect to any Strix server. The `strix cloud` commands and their login, the Strix Cloud adverts, the e-mail verification, report mail and feedback in the viewer are removed. A finished run in the viewer has a PDF download; it is not encrypted, while `amberowl report --format pdf` still encrypts. The installed package is named `amberowl` (pipx, uv and pip show that name). The import package `strix`, the `strix` command, the `STRIX_*` variables and `~/.strix` keep their names, so existing scripts keep working. Because the SARIF tool name changed, a code scanning service may list existing findings once as new. See [ADR-0020](docs/adr/0020-no-strix-name-and-no-strix-servers.md) and [ADR-0023](docs/adr/0023-installed-package-named-amberowl.md).

## Quick install

**You need:** Docker (running), Python 3.12+, [pipx](https://pipx.pypa.io/), git, and an API key for an [LLM provider](https://docs.strix.ai/llm-providers/overview).

```bash
git clone https://github.com/jakobkretz/amberowl.git
cd amberowl
pipx install --editable .   # the `amberowl` command
amberowl --version          # prints "amberowl <fork version> (upstream <upstream version>)"
```

pipx and pip install only the Python packages. Docker, a graphical browser (to open links), xdg-utils on Linux and git come from the system; `amberowl doctor` checks them and the sandbox image, and prints how to fix what is missing. If the web GUI finds no browser on Linux, it offers to install one.

`strix` is installed as a second name for the same command, so everything in the documentation works with either one. Already have upstream Strix installed? Install amberowl beside it with a suffix, which gives you `amberowl-dev` and `strix-dev`:

```bash
pipx install --editable --suffix=-dev . --force
amberowl-dev --version
```

Configure the model (any [LiteLLM model id](https://docs.strix.ai/llm-providers/overview)) and, optionally, web search:

```bash
export STRIX_LLM="openrouter/z-ai/glm-5.3"
export LLM_API_KEY="your-api-key"
export EXA_API_KEY="your-exa-key"     # optional: lets agents look up CVEs and docs (or PERPLEXITY_API_KEY)
```

The first scan builds the fork sandbox image `amberowl-sandbox:1.4.2-fork.9` on your computer. Docker downloads the upstream image `ghcr.io/usestrix/strix-sandbox` and adds the fork's tools. That is several GB and can take a while; it needs BuildKit (`docker buildx`), which current Docker has. A new version of the image is built once more, with the parts that are already there. Versions up to 1.49.0 can no longer download their image, so update amberowl first.

> [!WARNING]
> The upstream section below describes upstream's installer and upgrade commands (`curl -sSL https://strix.ai/install | bash`, `strix --update` for its binary, `pipx upgrade strix-agent`). They install **upstream** Strix, without the changes of this fork; for this fork use [Updating the fork](#updating-the-fork) below.

### Updating the fork

amberowl tells you when a newer version is on `main` (it checks at most once a day; `STRIX_NO_UPDATE_CHECK=1` turns that off). At an interactive terminal, answer `y` at the prompt; `amberowl --update` works from any shell. In a checkout on `main` either one runs `git pull --ff-only`, which only moves forward and stops if the history has diverged or local changes are in the way; on another branch it only tells you what to run. If the dependencies or commands of amberowl changed, it prints the reinstall command (`pipx install --editable "<checkout>" --force`). An install made with pipx, `uv tool` or pip is reinstalled from this repository with the same tool, keeping a pipx `--suffix` you chose (on Windows it prints the command to run after closing strix). Standalone binaries are not replaced by this fork. The native window (`amberowl app`, 1.44 to 1.46) was removed in 1.47.0; `amberowl gui` replaces it, and the first start after the update removes its Qt packages (pipx and uv installs). The examples in `--help` use the name you started strix with.

Every version also has a release on the [releases page](https://github.com/jakobkretz/amberowl/releases), tagged `amberowl-v<version>` (for example `amberowl-v1.50.0`; up to 1.49.0 the tags are `fork-v<version>`). To stay on one version instead of following `main`, install its tag: `pipx install "git+https://github.com/jakobkretz/amberowl.git@amberowl-v1.50.0"`. `amberowl --update` keeps tracking `main`.

Installed before 1.18.0, when the project was called strix-fork? Update once with `strix --update`; if it asks for a reinstall, run the command it prints, and the `amberowl` command is there. If you ran `git pull` yourself, run `pipx install --editable . --force` in the checkout (with your `--suffix`, if you use one). `strix` keeps working either way.

Installed before 1.39.1? The package was named `strix-agent` and is now `amberowl`. With pipx, `amberowl --update` or `pipx install --editable . --force` in the checkout installs `amberowl` beside the old `strix-agent` environment and moves the commands over, also with a `--suffix`. The old environment is then unused; `amberowl doctor` shows the command that removes it (`pipx uninstall strix-agent`, plus your suffix). On Windows, run that command before the installation, because there it can remove the new commands as well. With uv, first run `uv tool uninstall strix-agent`, then `uv tool install "git+https://github.com/jakobkretz/amberowl.git"`; in the other order the command is removed. With pip, run `pip uninstall strix-agent` first, then install, because both packages own the same files. Right after the update, the old process may still print the old version number once; a new `amberowl --version` shows the current one.

## First steps

**1. Review a codebase** (white-box, quick and cheap):

```bash
amberowl --target ./my-app --scan-mode quick --max-budget 5
```

**2. Test a running web app with an engagement brief.** Facts about the target help the agents far more than generic methodology. Write a short brief, ideally with the [client questionnaire](docs/usage/instructions.mdx#questions-to-ask-the-client):

```markdown
<!-- brief.md -->
Online shop for B2B customers. Roles: buyer, approver, admin.
Critical flows: checkout, order approval, invoice download.
Rules: a buyer sees only orders of their own company; orders above 10,000 EUR need an approver.
Worst outcome: one company reads or approves another company's orders.
buyer-a must stay usable: do not delete it or change its password.
```

```bash
amberowl --target https://staging.shop.example.com --instruction-file ./brief.md
```

**3. Add test accounts without giving the passwords to the model.** Describe them in an auth profile file (see [Authenticated testing](#authenticated-testing-credentials-never-reach-the-model)); with two or more roles the agents also test authorization between them:

```bash
export STRIX_BUYER_PASSWORD=... STRIX_ADMIN_PASSWORD=...
amberowl --target https://staging.shop.example.com --instruction-file ./brief.md \
  --auth-profile ./auth-profiles.yaml
```

**4. Keep the scan inside the agreed scope** for engagements with a strict scope:

```bash
amberowl --target https://staging.shop.example.com --hard-scope \
  --scope-allow '*.api.shop.example.com' --scope-passage login.idp.example.net
```

**5. Read the results** in `amberowl_runs/<run-name>/`: `penetration_test_report.md` (or `report.html`), one file per finding in `vulnerabilities/`, `findings.sarif`, and `run.json` with status and cost. Findings that a callback or an authorization replay proves carry a **machine-checked evidence** section. `amberowl report <run-name> --format pdf` writes an encrypted PDF.

**6. Re-test after a fix:**

```bash
amberowl --retest amberowl_runs/<run-name>
```

For CI and scripts add `-n` (headless): exit code `2` means findings at the gate (`--fail-on` sets it; informational findings do not fail by default), `1` a fatal error, `0` neither. A `0` also follows a budget stop, so check `status` in `run.json` before calling a run clean. Every option is in the [CLI reference](docs/usage/cli.mdx) and the main environment variables in the [configuration reference](docs/advanced/configuration.mdx).

## Fork features in detail

### Deeper Testing

- **Fixed Checks** - every full scan of a web target checks the start page the same way, without an agent deciding it and without model costs: security headers, cookie attributes, CORS, exposed standard files (`.git`, `.env`, API descriptions, `robots.txt`, `security.txt`), error pages with details, GraphQL introspection, JavaScript libraries with known flaws (retire), source maps, the redirect to HTTPS, TLS protocols and certificate, the 100 most common TCP ports, and a small fixed set of nuclei templates that only read. `standard` adds templates for critical and high CVEs that are known to be exploited known TLS weaknesses, and 1000 ports, `deep` more CVEs since 2021, ciphers and key exchange. Ports are scanned only on the host of a web address you gave, never on your own computer, and all 65535 only with `--all-ports` or the **Ports** tile ([ADR-0035](docs/adr/0035-a-port-scan-as-a-fixed-check.md)). `standard` and `deep` also ask for about 7,000 and 35,000 common names of hidden files and directories (SecLists), slowly, last of all, and only until the target blocks; names that could change something, like `logout` or `delete`, are left out ([ADR-0038](docs/adr/0038-search-for-hidden-paths.md)). With source code, trivy lists dependencies with known flaws and gitleaks lists secrets, in `standard` and `deep` also those in the git history. The value of a secret is never stored or sent to the model, and settings in the repository cannot hide anything from the two tools ([ADR-0037](docs/adr/0037-source-code-in-the-fixed-checks.md)). The rules have a fixed state and ship with the sandbox image, so nothing is loaded during a scan and two scans can be compared ([ADR-0032](docs/adr/0032-fixed-rule-sets-for-the-standard-checks.md)). `--fresh-rules`, or the **Rules** tile, loads the newest rules from GitHub for one scan instead. What the output proves is filed from fixed templates in English or German; what needs judgement goes to an agent as an open coverage row. A check that was blocked or cut off is never shown as clean. The depth is a preset: the tiles under **Checks** on the start page show what it sets, and each value can be changed there or with `--check-level`, for example `--check-level paths=long` in a quick scan ([ADR-0048](docs/adr/0048-the-depth-is-a-preset.md)). `--checks classic`, or **Old** below the depth in the web GUI, leaves them out ([ADR-0029](docs/adr/0029-fixed-checks-run-without-a-model.md))
- **Multi-Identity Authorization Testing** - `diff_replay` replays captured requests as every other identity (and anonymously), compares the response content and flags IDOR/BOLA and partial leaks of the owner's data, with results in `authz_matrix.json`. A comparison with only a visitor without a login is marked as such and asks for a second user. An agent that closes an authorization check as safe without comparing two users is reminded once, with the captured requests to use; the same goes for injection checks and `probe_anomalies`
- **Who May Write?** - an agent that stores a test payload in the target and closes the check as safe is asked once per surface whether that write should have been allowed, so a missing permission check found on the way is reported too
- **Anomaly Probing** - `probe_anomalies` mutates each input of a captured request (quotes, template markers, type flips, boundaries, duplicates) against a repeated baseline, keeps only signals that reproduce, and stops at a WAF block page (`anomalies.json`)
- **Business-Logic Invariants** - agents record the app's rules (ownership, role gates, step order, single use, ...) and work through the ways each kind of rule usually breaks (`app_model.json`)
- **Attempt Memory** - agents write down each attempt on an open coverage row (`record_attempt`: what they tried, what happened, what to try next). The attempts stay word for word on the row, come back to the agent after its context is summarized, and reach the next agent that picks the row up, so filtered payloads and failed bypasses are not tried again. A failed attempt never closes a row
- **Target Facts Across Scans** - agents record what the target is built from (framework, server, auth scheme, API style, hosting) with the evidence they saw it in (`record_target_fact`); security verdicts are refused there. A later scan of the same target can read the facts of the latest completed earlier scan, up to 90 days old, with their date (`get_prior_target_facts`), as leads to verify rather than findings. Facts stay in `amberowl_runs/<run>/.state/target_facts.json` on your machine; nothing is added to the prompt unless an agent asks
- **Attack Chains** - findings record what they give an attacker (`grants`), and the root agent links them into end-to-end attacks with their own severity (`attack_chains.json`)
- **Authenticated Multi-Role Scans** - auth profiles per role, session checks and re-login, TOTP, and a secret vault that keeps credentials away from the model ([see below](#authenticated-testing-credentials-never-reach-the-model)). Agents keep the provided accounts working: deleting an account, changing its password, email or MFA, or revoking its sessions is done on an account they registered themselves, and on a provided account only as the last step. If a provided account is lost anyway, they note it and carry on with their own account instead of reading the failed login as a clean result
- **Out-of-Band Testing** - background interactsh helper with tagged callbacks for blind SSRF, XXE and command injection (self-hosted server via `STRIX_OAST_SERVER`)
- **Race-Condition Testing** - a sandbox helper releases up to 30 copies of a request at the same instant: an HTTP/2 single-packet attack when the server speaks HTTP/2, otherwise HTTP/1.1 last-byte sync. It can race several requests, such as the same action from two accounts. Output groups identical responses without echoing request content; agents confirm a race by the state it changed
- **Own Recording Proxy** - the sandbox records HTTP/1.1, HTTP/2, gRPC and WebSocket traffic with a proxy that is part of amberowl (`containers/proxy`, written in Go), and passes odd requests on byte for byte. The agents search the history with amberowl's own [filter language](docs/tools/proxy.mdx), and an index keeps searches fast, also in a long scan. It replaces Caido, which upstream Strix uses and this fork has removed. A repeated request says what did not reach the target as written.
- **Machine-Checked Evidence** - a report can cite the callback tags (`oast_tags`) and `diff_replay` requests (`authz_request_ids`) that prove it. The report tool checks each one when the finding is filed: a callback must have arrived, a replay must show another identity, or no login, getting the owner's data. What checks out is listed in the finding as machine-checked evidence, from structured fields only (protocol, source address, time, verdict), and in SARIF. A citation that does not check out never blocks the report; the agent is told and can look again. A verified `diff_replay` citation also adds the replay that proves it to the finding's request ids (if the proxy still has it and the 10-id limit leaves room) and closes the open coverage row `diff_replay` left for that endpoint; a report whose callback tags have not fired yet keeps one open coverage row until an update proves a callback
- **Gentle on Fragile Targets** - `--rate-limit` ceiling and a `target_health` tool that spots 429s, 5xx and WAF block pages so agents back off
- **Extra Skills** - CORS, account takeover, and CI/CD pipeline testing

### Reporting

- **Exports** - self-contained `report.html` once a scan has findings or a final result; `amberowl report` writes an encrypted PDF or fills your own Word template
- **Compliance Mapping** - findings mapped by CWE to OWASP Top 10 (2021) and CWE Top 25 (2024) in `compliance.json` and the report
- **Root-Cause Merging** - the same flaw at several endpoints becomes one finding with all affected locations, not many reports
- **CVSS 4.0 or 3.1** - findings are rated with CVSS 4.0 by default (`--cvss-version 3.1` to switch); the score is computed from the vector, and each metric carries the reason it was chosen. With CVSS 4.0, agents get the rating rules in 4.0 metric names
- **Report Language** - `--report-language German` (or `de`, `fr`, `pt-BR`, ...) writes findings and the summary in that language
- **Re-Tests** - `--retest` checks the findings of an earlier run and marks each `fixed`, `still_vulnerable`, `not_reproducible` or `inconclusive`. The fixed checks of that run are repeated without model costs and compared problem by problem

### Local Web GUI (Preview)

- **Scan in the browser** - `amberowl gui -t TARGET` runs a scan and shows it on a local page: scan state, target, model, cost, agents, findings, stop and quit. Every scan flag works except `-n`
- **Start page** - `amberowl gui` without a target opens a page for the model (tested before use), targets, optional enforced scope, brief, depth and budget. The provider of the model is chosen with a button; Other takes any LiteLLM name, and changing the provider empties the key and the address. Small tiles grow on a click to show their fields, and close with another click on their title, for rate limit, report language, CVSS version, files, secrets, code changes only and skills. Scan flags on the command line fill it in; typed secrets are saved in `~/.strix/secrets` when the scan starts. An optional name becomes the scan's folder name. For a ChatGPT model, or a Bedrock model with an AWS SSO profile, the page can also sign in: for an SSO profile with an `sso-session` section the browser opens on this computer, otherwise the page shows a code and an address to open, and the tokens are saved where the `aws` CLI and `strix auth` keep them, so you then test the model. The test shows the question, the time it took and the model's answer. The tested model has its own box, and only that model can start the scan. For Bedrock, "List available models" offers the models of the chosen profile and region to choose from; the test shows whether the account may use one. Sign-out buttons on the page end a sign-in or forget the model, so another account or model can be used. [Details](docs/usage/cli.mdx#web-gui-preview)
- **Test accounts** - The start page can take test accounts after the targets. At the start of the scan they are saved as an auth profile file in `~/.strix/auth-profiles`, readable only by you, which holds the passwords until you delete it, so a resumed run can use them. [Details](docs/usage/cli.mdx#start-page)
- **Sign in again** - If the AWS SSO or ChatGPT sign-in to the model is missing or expires during a scan, the scan pauses instead of failing. The page shows a "Sign in again" card that opens the browser the same way, or a code and an address after "Use a code instead", or "I signed in elsewhere, continue" after you ran `aws sso login` yourself. Headless scans (`-n`) are unchanged. [Details](docs/usage/cli.mdx#web-gui-preview)
- **Live activity** - Each agent's messages, tool calls and terminal output, with a "Messages only" filter. The activity arrives in the background, so the scan and approvals never wait for it
- **Chat with any agent** - A message interrupts the agent's current step. A message to an agent that is paused at the budget limit resumes the scan and its spending. Quick replies fit the moment: answers when an agent asks a question, next steps when a scan completes or an agent fails. They are fixed texts on the page
- **Findings** - Evidence, proof of concept and fix for each finding. "Ask about this finding" starts a question about it
- **Review and report** - Search and filter findings by severity and status, set a status (Open, Confirmed, False positive, Fixed) and write a private note per finding and for the scan. Notes stay out of agents and the model, and the report download (HTML, PDF or Word) includes them only when you tick that box. A Word template is picked in a folder dialog; the last one is offered again, and its warnings show after the download. Showing findings, notes and exporting use no model tokens. [Details](docs/usage/cli.mdx#web-gui-preview)
- **Leads** - Requests that the agents' access and input comparisons flagged, shown as leads, not findings, with the state of each follow-up. "Ask an agent to check" only prepares a message; viewing costs no tokens. [Details](docs/usage/cli.mdx#leads)
- **Re-test** - `amberowl gui --retest amberowl_runs/<run-name>` re-tests an earlier run and shows each of its findings as Still there, Unclear, Not testable as before, No result yet or Fixed, with evidence and a link to the finding that confirms it. The re-test uses model tokens, because agents try each attack again; the view itself uses none. The **Re-test** button on an earlier scan's page opens the start page with that scan's findings, targets, scope and rate limit, which can be changed; test accounts and secrets are not taken over. [Details](docs/usage/cli.mdx#re-test)
- **Approvals** - Each card names the kind of risk and offers "Block and suggest" replies. You can also write your own note of up to 500 characters, which the agent reads with the refusal. Approvals that wait are queued, and a long action has to be read to its end before it can be allowed
- **Stop one agent** - Stops that agent and the agents it started
- **Owl header** - The owl's eyes show the state: watching, alert when an approval waits, asleep when the scan has ended. On narrow screens the page switches between agents, activity and findings
- **New scan** - After a scan is shown, a button closes it (a running scan stops after a confirmation), keeps its results and shows the start page again behind the same link, without restarting `amberowl gui`. Each following scan runs in a fresh process. [Details](docs/usage/cli.mdx#new-scan), [ADR-0018](docs/adr/0018-each-following-scan-runs-in-a-fresh-process.md)
- **Scans** - The **Scans** button lists the scans of the current folder, in `amberowl_runs` and the older `strix_runs`, newest first, with a search. An earlier scan opens read-only, with its agents, activity, findings, leads, re-test results and report download; you can still change your own notes and status. The running scan goes on meanwhile, and the page says when it needs you. An unfinished earlier scan has a **Continue** button: the start page then asks only for the model and an optional budget, shows what the scan will use again, and goes on with its own options. Completed scans cannot be continued there, and only a scan that amberowl started here with unchanged settings can be. One scan runs in one amberowl at a time, also with `--resume`; a second one is refused. [Details](docs/usage/cli.mdx#scans), [ADR-0021](docs/adr/0021-only-own-scans-continue-in-the-gui.md), [ADR-0022](docs/adr/0022-one-process-per-scan-by-file-lock.md)
- **Folder for the scans** - The start page shows the folder that scans are stored in and read from. Before a scan starts, it can be changed: browse the folders of this computer or type a path, use a folder, or create a new one inside it. The Scans list then shows the scans of that folder, and new scans are stored there, including the ones started with New scan. amberowl must be allowed to write there. [Details](docs/usage/cli.mdx#folder-for-the-scans), [ADR-0024](docs/adr/0024-start-page-changes-the-working-folder.md)
- **Not there yet** - the start page cannot create an AWS profile; the profile must already be in `~/.aws/config`
- **Local only** - the page listens on 127.0.0.1 and accepts up to four tabs. The printed link is the only way in, and anyone with it can steer and stop the scan, so keep it to yourself. The scan goes on when the tab closes and ends with the stop button, with Ctrl-C or when the terminal closes. The GUI contacts no Strix service of its own

```bash
amberowl gui -t https://staging.shop.example.com --instruction-file ./brief.md
amberowl gui -t ./my-app --port 8765 --no-open   # fixed port, no browser launch
amberowl gui --hard-scope --max-budget 10        # start page, with scope and budget filled in
```

See the [CLI reference](docs/usage/cli.mdx#web-gui-preview) and [ADR-0013](docs/adr/0013-local-web-gui-shares-the-tui-session.md).

### Agents and Prompts

- **Engagement brief for every agent** - Your instructions sit verbatim in every agent's system prompt, sub-agents included, and survive long scans. Facts about the target (roles, critical flows, business rules, worst outcomes) feed the threat model, invariants and severity; see [what to write](docs/usage/instructions.mdx#what-to-write), with [questions to ask the client](docs/usage/instructions.mdx#questions-to-ask-the-client) and a [prompt that drafts the brief from documents](docs/usage/instructions.mdx#drafting-a-brief-from-documents). amberowl prints a note at start when the instructions pass about 12,000 characters, since every agent pays for them (once per agent with prompt caching, every turn without)
- **Lean, cache-friendly prompts** - Each agent gets only the instructions its scan can use: the CVSS version you rate with, white-box guidance only when source code is in scope (a local directory or a cloned repository), and MCP tools only when MCP connections are configured. Every agent of a scan shares the same prompt prefix, so the provider's prompt cache serves it

### Authenticated Testing: Credentials Never Reach the Model

Don't write passwords or API keys into `--instruction` or an instruction file: that text is sent to your LLM provider as-is. Give credentials to amberowl instead. Agents then only see placeholders such as `{{secret:admin.password}}`, and amberowl swaps in the real value locally, encoded for where it lands, right before a command runs or a request is sent. Everything that comes back (tool output, reports, `run.json`, logs) is masked again, and a final check scrubs every request to the model.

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
amberowl --target https://your-app.com --auth-profile ./auth-profiles.yaml
```

Agents receive `{{secret:admin.password}}`, `{{totp:admin}}` (a fresh code each time), `{{secret:<profile>.header.<Name>}}` and `{{secret:<profile>.cookie.<name>}}`. With two or more roles, amberowl also tests authorization between them (IDOR, privilege escalation).

**Single secrets** such as API keys: pass them with `--secret NAME=env:VAR` (or `NAME=file:PATH`), or type them on the start page of `amberowl gui`, and refer to them as `{{secret:NAME}}`:

```bash
export STAGING_API_KEY=...
amberowl --target https://staging.your-app.com --secret api_key=env:STAGING_API_KEY \
  --instruction "Send the API key {{secret:api_key}} in the X-Api-Key header."
```

A value written directly on the command line is rejected, so it never ends up in your shell history. Values live in memory only: export the variables again before `--resume`. Values typed on the start page are kept in files instead, one per secret in `~/.strix/secrets`, readable only by you, so `--resume` works without them. A registered value that also appears in your instructions is replaced with its placeholder before the scan starts.

**Secrets found in the target** (private keys, cloud and API tokens, database URL passwords, signing secrets) are vaulted the same way the moment a tool output shows them: agents see `{{secret:found.<kind>.<fingerprint>}}`, can still use the value against in-scope targets, and reports show only the kind and a fingerprint. The same secret always gets the same name.

> This protects your credentials from the model provider. It is not a defence against an agent that deliberately re-encodes a value, and session tokens the target issues during the test are not masked yet. Use dedicated test accounts. Details: [Auth profiles and secrets](docs/usage/instructions.mdx#secrets).

### Re-Tests, Rate Limits and Report Language

```bash
# Re-test the findings of an earlier run after a fix (uses that run's targets)
amberowl --retest amberowl_runs/<run-name>

# Fragile or production system: at most 5 requests per second
amberowl --target https://your-app.com --rate-limit 5

# Findings and summary in German
amberowl --target https://your-app.com --report-language German
```

### Hard Scope and Data Egress

By default scope is advisory, as in upstream Strix: the targets are the starting point and agents are told to stay on them. For engagements with a strict scope, turn on `--hard-scope`:

```bash
# Only shop.example.com, its API subdomains and one internal port may be tested;
# the SSO it redirects to may be visited to log in, never tested
amberowl --target https://shop.example.com --hard-scope \
  --scope-allow '*.api.example.com,10.0.0.0/24:8443' \
  --scope-passage login.idp.example.net
```

- The request tools (`repeat_request`, `diff_replay`, anomaly probing) refuse every host outside the targets and `--scope-allow`. Patterns: `host`, `*.example.com` (subdomains), `host:8443` (one port), `10.0.0.0/24`, `[2001:db8::1]:443`. A target host is in scope on every port; hosts an API spec declares as servers join the scope too.
- `--scope-passage` hosts (identity providers, SSO) may be opened in the browser to sign in. The request tools refuse them and agents are told never to test them.
- Stored and found secrets are not filled into requests to hosts outside the scope and its passage hosts, nor into shell commands whose URLs name such hosts.
- **The network enforces it too**, so no shell tool can get around it: the sandbox runs without `NET_ADMIN`/`NET_RAW` (even root in it cannot change firewall rules, send raw packets or open a tunnel), and a small warden container in the sandbox's network namespace drops every connection outside the scope. In-scope names are resolved by the warden, so rotating CDN addresses and wildcard subdomains keep working; a name that suddenly resolves to a private or link-local address (cloud metadata, your LAN) is refused unless you allowed that address. Passage hosts are reachable on ports 80/443 at a browsing rate. A passage host given by its exact name, or as an address range, also works when it resolves to a private address, as sign-in hosts inside a company network often do. Only the addresses it had when the scan started are accepted that way; a wildcard passage pattern is still refused on private addresses. The OAST server stays reachable for blind-callback detection.
- Refused connections land in `run.json` under `scope.blocked`, with the host name a tool asked for, so you can see what a scan needed and widen the scope next time.
- `--resume` keeps a hard scope hard. Without `--hard-scope` nothing changes.

Limits under hard scope: raw-socket scans do not work (agents use `naabu -s c`; SYN scans and host discovery with raw packets fail), VPN tunnels in the sandbox, FUSE mounts and an upstream proxy are refused, it needs the Docker runtime and the fork sandbox image `1.4.2-fork.2` or newer, JavaScript or assets from third-party CDNs load only if you allow those hosts, DNS lookups still go to your resolver (so DNS tunnelling stays possible), and the host kernel needs nftables concatenated sets (Linux 5.6+, which Docker Desktop and WSL2 have). An exact host rule also opens its subdomains at the network level (the request tools still check the exact host), and allowing a host on a shared CDN address opens that address.

What leaves your machine, by default:

| Traffic | Default |
| --- | --- |
| Prompts to your LLM provider | needed; credentials and found secrets are masked |
| Usage data | **never sent**; there is no telemetry server and no setting turns it on |
| Web search (Perplexity/Exa) | only questions that name no target host or IP; `STRIX_WEB_SEARCH_ALLOW_TARGET=true` for OSINT work |
| OAST callbacks | public interactsh server by default; a callback carries what the payload puts in it, so self-host with `STRIX_OAST_SERVER` for real engagements |
| nuclei callbacks | off; nuclei uses your `STRIX_OAST_SERVER` when it is set, never the public servers by default |
| trufflehog | never verifies found keys against vendor APIs |

Every setting named here and the main user-facing environment variables are listed in the [configuration reference](docs/advanced/configuration.mdx).

### Sandbox Image and Password Cracking

The sandbox image is `amberowl-sandbox:<version>`, built on your computer by the first scan from `containers/Dockerfile.fork` (`STRIX_IMAGE` overrides it). It is the upstream image `ghcr.io/usestrix/strix-sandbox`, pinned by digest in that Dockerfile, plus SecLists, rockyou, exiftool, john (jumbo), hashcat, testssl.sh and the rule sets of the fixed checks (nuclei-templates, retire, the trivy database of the day of the build), with every tool that upstream pulls unpinned locked to a checked version. Nmap, Ncat and Ndiff are removed, because their licence does not fit amberowl's ([ADR-0041](docs/adr/0041-licence-rules-for-a-published-image.md)); you can add them in an image of your own. amberowl does not publish this image: the upstream image it is built on contains a program whose terms do not allow passing it on without permission, and the local build keeps those lower layers ([ADR-0031](docs/adr/0031-sandbox-image-built-on-the-users-computer.md)). Kali packages come from the current archive, so two local builds are not bit-identical. CI checks that the upstream tag still points to the pinned digest. The image shows up in `docker images` under its name and tag, so old versions are easy to spot and remove. hashcat runs on the CPU; to give it an NVIDIA GPU, install the NVIDIA Container Toolkit and set:

```bash
export STRIX_SANDBOX_GPU=nvidia   # falls back to the CPU with a warning when no toolkit is found
```

### Reports & Exports

Every run directory under `amberowl_runs/<run-name>/` holds:

| File | Content |
| --- | --- |
| `penetration_test_report.md`, `report.html` | Full report; the HTML is self-contained |
| `vulnerabilities.json`, `vulnerabilities/*.md` | Findings with PoCs and CVSS 4.0 (`--cvss-version 3.1` to switch); dependency CVEs stay informational until an exploit proves them |
| `findings.sarif` | SARIF 2.1.0 for code-scanning UIs |
| `compliance.json` | OWASP Top 10 / CWE Top 25 mapping |
| `attack_chains.json` | Findings linked into end-to-end attacks |
| `authz_matrix.json`, `anomalies.json`, `app_model.json` | Results of authorization testing, anomaly probing and business-logic invariants |
| `retest.json` | Verdicts of a `--retest` run, and its fixed checks compared with the earlier run |
| `checks.json` | Results of the fixed checks per origin, in the same order and form in every run |
| `components.json` | All packages and versions that the fixed checks found in your source code, per lock file |
| `run.json` | Run metadata: status, cost, configuration |

Scans from before the rename stay in `strix_runs/<run-name>/` and still work with `--resume`, `--retest`, `view`, `report` and the listings. New scans go to `amberowl_runs/`, which holds a `.gitignore` with `*` so git leaves them alone.

```bash
amberowl report                                   # latest run as HTML
amberowl report my-run --format pdf               # AES-256 encrypted PDF, password printed once
amberowl report my-run --format docx --template ./our-template.docx   # fill your own Word template
```

See [Word templates](docs/usage/docx-templates.mdx) for the fields a template can use.

## 🧪 Benchmark

`benchmarks/bench_shop` is a small, seeded vulnerable shop with a scorer, so changes to Strix can be measured instead of guessed:

```bash
python -m benchmarks.bench_shop --port 8088                      # start the app
python -m benchmarks.bench_shop.scorer amberowl_runs/<run-name>     # score a scan of it

# A/B comparison: full toolset vs. agents without the newer tools
python -m benchmarks.run_bench --variants full,baseline --repeats 3 --scan-mode quick --max-budget 4 --batch-budget 30

# Does an engagement brief help? Scans with a client-style brief vs. without
python -m benchmarks.run_bench --variants brief,brief_min,full --compare brief,full --repeats 3 --scan-mode quick --max-budget 4 --batch-budget 45
```

`STRIX_DISABLED_TOOLS` (any of `diff_replay`, `probe_anomalies`, `record_invariant`, `list_invariants`, `record_attempt`, `record_target_fact`, `get_prior_target_facts`) turns individual tools off for such comparisons; the `brief` and `brief_min` variants pass an engagement brief with `--instruction-file`. See [benchmarks/README.md](benchmarks/README.md).

## For Contributors to This Fork

Start with the [fork onboarding guide](docs/FORK_ONBOARDING.md), then the [module codemaps](docs/CODEMAPS/INDEX.md). For a guided walk through the fork's features, open [`.tours/feature-explainer-fork-features.tour`](.tours/feature-explainer-fork-features.tour) with the CodeTour extension. Why the fork's guarantees are built the way they are is recorded in the [architecture decision records](docs/adr/README.md). Pull requests and issues for the fork go to [jakobkretz/amberowl](https://github.com/jakobkretz/amberowl). Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## License and Modifications

Strix is licensed under the [Apache License 2.0](LICENSE), Copyright 2025 OmniSecure Inc. The modifications in amberowl are Copyright 2026 Jakob Kretz and distributed under the same license. As the license asks of modified versions:

- the full license text is in [LICENSE](LICENSE), unchanged;
- [NOTICE](NOTICE) states that this is a modified version and summarises what was changed;
- the table [What this fork changes](#what-this-fork-changes) lists the changed areas, and `git log --stat upstream/main..main` shows every changed file; changed source files also say so in a comment at the top;
- all copyright and attribution notices of the original remain in place;
- the Strix name and logos are used only to describe where this fork comes from.

---

## Upstream Strix README

The rest of this page is the README of [usestrix/strix](https://github.com/usestrix/strix), kept unchanged. Its install and update commands install upstream Strix, not this fork, and its Cloud, Enterprise and community links belong to the upstream project.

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

### Graph of Agents (Multi-Agent Pentesting)

Advanced multi-agent orchestration for comprehensive automated penetration testing:

- **Distributed Pentesting** - Specialized AI agents for recon, exploitation, and post-exploitation
- **Scalable Security Testing** - Parallel execution across multiple targets for fast, comprehensive coverage
- **Dynamic Coordination** - Agents share discoveries, chain vulnerabilities, and collaborate like a red team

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
# Grey-box authenticated testing
strix --target https://your-app.com --instruction "Perform authenticated testing using credentials: user:pass"

# Multi-target testing (source code + deployed app)
strix -t https://github.com/org/app -t https://your-app.com

# Targets from a file, one target per non-empty, non-comment line
strix --target-list ./targets.txt
```

See the [CLI reference](https://docs.strix.ai/usage/cli) for every option, including scan modes, diff scope, instruction files, and budgets.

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
> See the [configuration reference](https://docs.strix.ai/advanced/configuration) for every environment variable.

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

## Documentation

Full documentation is available at **[docs.strix.ai](https://docs.strix.ai)** - including detailed guides for usage, CI/CD integrations, skills, and advanced configuration.

## Contributing

We welcome contributions of code, docs, and new skills - check out our [Contributing Guide](https://docs.strix.ai/contributing) to get started or open a [pull request](https://github.com/usestrix/strix/pulls)/[issue](https://github.com/usestrix/strix/issues).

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
