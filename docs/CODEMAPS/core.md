# Core Codemap (`strix/core`)

Generated: 2026-12-22 (1.39.0: `run_lock.py` added)

**Purpose:** the scan runner and the run-time machinery around it: the agent loop, sub-agent coordination, budget hooks, scope policy, the secret vault and found-secret masking, auth profiles, retest, OAST, traffic limits and action approval.

**Entry Points:** `run_strix_scan` (`strix/core/runner.py`), `run_agent_loop` and `spawn_child_agent` (`strix/core/execution.py`), `AgentCoordinator` (`strix/core/agents.py`)

## Architecture

```
interface/cli.py or tui/runtime.py
  -> run_strix_scan                          runner.py
       set_scan_scope(ScopePolicy)           scope_policy.py  (hard scope)
       session_manager.create_or_reuse       runtime/session_manager.py  (sandbox)
       build_root_task / build_scope_context inputs.py
       build_strix_agent                     agents/factory.py
       ReportUsageHooks                      hooks.py  (budget + usage ledger)
       AgentCoordinator + ActionApprovalGuard
         -> run_agent_loop                   execution.py
              _run_cycle / _run_until_lifecycle
              spawn_child_agent / respawn_subagents
  -> session_manager.cleanup(scan_id)
```

## Key Modules

| Module | Purpose | Key symbols |
|--------|---------|-------------|
| `runner.py` | Starts a scan: sandbox, root agent, hooks, record | `run_strix_scan`, `has_source_targets`, `_configure_retest`, `_record_scope_blocks`, `_compose_root_instructions_override` |
| `execution.py` | Agent loop, retries, child spawning, lifecycle | `run_agent_loop`, `spawn_child_agent`, `respawn_subagents`, `_run_cycle`, `_is_transient_model_error`, `ProviderRefusalError` |
| `agents.py` | Agent registry and parent/child messaging | `AgentCoordinator`, `AgentRuntime`, `coordinator_from_context`, `notify_parent_on_terminal` |
| `hooks.py` | Run hooks: budget bands, wrap-up directives | `ReportUsageHooks`, `BudgetExceededError`, `SubagentBudgetReservedError`, `recomputed_budget_flags` |
| `inputs.py` | Builds the root task and the scope context (which carries the user's instructions to every agent) | `build_root_task`, `build_scope_context`, `build_scan_targets`, `make_model_settings`, `child_initial_input` |
| `sessions.py` | Per-agent SQLite conversation sessions | `open_agent_session`, `replace_session_items`, `enforce_image_budget` |
| `paths.py` | Run directory layout: new runs go to `amberowl_runs/`, runs already in `strix_runs/` are still found; creates the `.gitignore` in the new folder | `run_dir_for`, `create_run_dir`, `stored_run_dirs`, `runtime_state_dir`, `latest_run_dir` |
| `run_lock.py` | One process per scan: an operating system file lock (`fcntl.flock`, `msvcrt.locking` on Windows) on `.state/in-use.lock` of the scan; a lock that the system refuses raises `RunInUseError`, a file system without locks only logs a warning; released when the process ends or by `release_runs` | `lock_run`, `release_runs`, `RunInUseError` |
| `own_runs.py` | Notes, under `~/.strix/started` keyed by the scan folder path, a hash of the settings in `run.json` when a scan starts or goes on (`ReportState.set_scan_config`); the web GUI continues only a scan whose note matches. Does not cover the agent history or notes in the folder | `remember_run`, `is_own_run` |
| `scope_policy.py` | Hard-scope rules and refusals | `ScopePolicy`, `ScopeRule`, `parse_rules`, `hard_scope_config`, `set_scan_scope`, `request_refusal`, `connection_refusal`, `secret_refusal` |
| `secrets_vault.py` | Placeholder store and substitution | `SecretVault`, `get_vault`, `register_secret_specs`, `totp_code`, `substitute_shell` |
| `auth_profiles.py` | Loads `--auth-profile` files and registers their secrets | `AuthProfile`, `load_auth_profiles`, `register_auth_profiles`, `auth_profile_sandbox_files`, `render_auth_profiles_section` |
| `found_secrets.py` | Vaults secrets seen in target output; report redaction | `capture`, `redact_for_report`, `redact_data_for_report`, `fingerprint` |
| `action_approvals.py` | LLM and human gate on risky tool calls | `ActionApprovalGuard`, `LlmJudge`, `check_action`, `guard_function_tool`, `separate_tool_timeout` |
| `strix/llm/sign_in.py` (outside `core/`) | Pauses a scan when the model's sign-in is lost, then waits for the sign-in before the same call is repeated; wraps tool time limits so they do not run during the wait | `sign_in_pause`, `wait_for_sign_in`, `current_epoch`, `deadline_stops_for_sign_in` |
| `strix/llm/provider_errors.py` (outside `core/`) | Classifies provider errors; `classify_sign_in_loss` finds an expired AWS SSO or ChatGPT sign-in under LiteLLM's generic 500 | `classify_provider_failure`, `classify_sign_in_loss` |
| `retest.py` | Re-runs the findings of an earlier run | `load_retest_source`, `retest_scan_config`, `build_retest_document`, `reported_checks` |
| `oast.py` | Out-of-band callback helper for the sandbox | `start`, `url`, `poll`, `status`, `stop`, `oast_sandbox_files` |
| `race.py` | Places the race helper in the sandbox | `race_sandbox_files`, `RACE_HELPER_SANDBOX_PATH` |
| `checks/` | Fixed checks beside the agents: `run.py` runs them and hands over results, `levels.py` holds what each depth means for them (`--check-level`), `probe.py` is the client in the sandbox, `web.py`, `scripts.py` (libraries, source maps), `nuclei.py`, `ports.py` (open ports, `port_probe.py` makes the connections in the sandbox, `common_ports.py` lists the ports of the smaller sets and is filled by `scripts/common_ports.py`), `paths.py` (hidden paths with ffuf), `source.py` (dependencies and secrets in source code, `source_probe.py` runs trivy and gitleaks in the sandbox) and `tls.py` judge the answers, `nuclei_templates.json` lists the templates per level (written by `scripts/nuclei_lists.py` with `template_filter.py`), `fresh_rules.py` loads newer rules for `--fresh-rules`, `findings.py` holds the templates, `compare.py` compares with the earlier scan in a re-test | `FixedChecks`, `fixed_checks_wanted`, `current_checks` |
| `nuclei_config.py` | Turns off nuclei's public callback servers in the sandbox | `configure_nuclei` |
| `race_helper.py` | Standalone race helper run in the sandbox: HTTP/2 single packet or HTTP/1.1 last-byte sync | `race_h2`, `race_h1`, `main` |
| `traffic.py` | Rate limit and WAF/block detection | `set_scan_rate_limit`, `scan_rate_limit`, `detect_waf`, `tally`, `verdict`, `traffic_policy` |
| `anomaly.py` | Mutation and scoring engine for anomaly probes | `injection_points`, `mutations`, `apply`, `score`, `Baseline` |
| `http_diff.py` | Access classification for multi-identity tests | `classify_access`, `looks_denied`, `canaries`, `HttpResponse` |
| `replay.py` | Budgeted replay of captured requests | `Replayer`, `Budget`, `CapturedRequest`, `is_unsafe` |
| `ablation.py` | Reads `STRIX_DISABLED_TOOLS` for A/B runs | `disabled_tools`, `UnknownDisabledToolError` |
| `agent_processes.py` | Tags shell commands per agent; reaps them | `tag_command`, `reap_agent_processes` |
| `report_language.py` | Normalises the report language | `normalize_report_language`, `report_language_code` |

## Data Flow

1. The CLI or TUI builds `scan_config` (targets, scope, budget, auth profiles) and calls `run_strix_scan`.
2. Auth profiles are loaded and their secrets are registered in `SecretVault`; the model later sees only `{{secret:...}}` placeholders.
3. Each agent turn goes through `run_agent_loop`. Tool results pass through the factory wrappers (see [agents.md](agents.md)); newly seen secrets are captured by `found_secrets.capture`.
4. `ReportUsageHooks` watches spend against `--max-budget` and steers agents toward wrap-up in bands.
5. Under `--hard-scope`, `request_refusal` and `connection_refusal` check each request or connection before it leaves; `secret_refusal` refuses to fill stored secrets into a command that names an out-of-scope host (passage hosts are exempt).
6. At the end, `session_manager.cleanup` tears the sandbox down and `strix/report/` writes the artefacts.

## Fork Features Here

- **Auth profiles and secret vault:** `auth_profiles.py`, `secrets_vault.py` (`--auth-profile`, `--secret`).
- **Found secrets masked:** `found_secrets.py`.
- **Hard scope (tools side):** `scope_policy.py` (`--hard-scope`, `--scope-allow`, `--scope-passage`; the network side is in [runtime.md](runtime.md)).
- **Retest:** `retest.py` (`--retest`).
- **Own scans:** `own_runs.py`, the settings note the web GUI checks before it continues a scan.
- **One process per scan:** `run_lock.py`, used by `scan_setup.py` (new scans and `--resume`) and released in `main.py` and `web/setup.py`.
- **Traffic limits:** `traffic.py` (`--rate-limit`).
- **Action approval:** `action_approvals.py` (`STRIX_ACTION_APPROVALS`, `STRIX_ACTION_APPROVAL_MODE`).
- **Multi-identity and anomaly tests:** `http_diff.py`, `replay.py`, `anomaly.py` (used by `strix/tools/diff_replay/` and `strix/tools/probe_anomalies/`).
- **OAST helper:** `oast.py` (`STRIX_OAST_SERVER`).
- **Fixed checks:** `checks/` (`--checks`), started in `runner.py`; `finish_scan` waits for them.
- **Race helper:** `race.py` places `race_helper.py` at `/workspace/.strix/race/race.py`.
- **Report language:** `report_language.py` (`--report-language`).

## External Dependencies

- `openai-agents` (`>=0.19.0,<0.20`) - `Runner`-level loop types, `RunHooks`, `SQLiteSession`
- `pydantic` - `AuthProfile` and settings models
- `litellm` - model cost lookup used by the usage ledger

## Related Areas

- [agents.md](agents.md) - builds the agents this runner starts
- [tools.md](tools.md) - tools that call the scope and vault helpers
- [runtime.md](runtime.md) - sandbox lifecycle used by `run_strix_scan`
- [report.md](report.md) - usage ledger and report writers
- [INDEX.md](INDEX.md)
