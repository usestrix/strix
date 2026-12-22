# Interface Codemap (`strix/interface`, Python side)

Generated: 2026-12-22 (web GUI re-test view, sign-in pause, model list for Bedrock and kept-ready model test added)

**Scope:** the Python side only, plus the web GUI page: its built files (`web/static/`) and their React source (`strix/interface/viewer/frontend/gui/`). The Bubble Tea TUI in Go (`strix/interface/tui/cmd`, `strix/interface/tui/internal`) and the React viewer front end (`strix/interface/viewer/frontend/src`) are not covered here.

**Purpose:** the command line: parses flags and subcommands, prepares a run (targets, scope, model check, workspace), starts the headless or TUI scan, and provides the side commands `report`, `view`, `cloud`, `login`/`auth`, `completions`, and the update check. It also runs a scan in the local web GUI (`gui`, preview).

**Entry Points:** `main` (`strix/interface/main.py`), `parse_arguments` (`strix/interface/cli_args.py`), `run_cli` (`strix/interface/cli.py`), `prepare_run` (`strix/interface/scan_setup.py`), `run_tui` (`strix/interface/interactive.py`), `run_web_gui` (`strix/interface/web/runtime.py`)

## Architecture

```
strix (console script) -> interface/main.py: main
  argv[1] == "view"        -> viewer/cli.py: run_view
  argv[1] == "report"      -> report_cli.py: run_report
  argv[1] == "auth"        -> auth_cli.py: run_auth
  argv[1] == "completions" -> completions.py: run_completions
  argv[1] == "cloud"       -> cloud/__init__.py: run_cloud
  argv[1] == "gui"         -> web/cli.py: parse_gui_options (the rest is a scan line)
  otherwise                -> cli_args.parse_arguments
       -> scan_setup.prepare_run (targets, scope, workspace, telemetry)
       -> preflight_model_connection / preflight_request (scan_setup.py)
       -> headless:  cli.py: run_cli    -> core/runner.py: run_strix_scan
       -> TUI:       interactive.py: run_tui -> tui/runtime.py: GoTuiRuntime
                       -> tui/sidecar.py launches the Go binary
                       -> tui/backend/server.py: TuiBackendServer (protocol to Go)
       -> web GUI:   web/runtime.py: run_web_gui -> WebRuntime
                       -> web/server.py: WebServer (127.0.0.1 HTTP and WebSocket)
                       -> web/client.py: WebClient (protocol v3 per tab)
                          -> web/findings.py, web/review.py, web/export.py (findings, notes, report download)
                          -> web/leads.py (leads from diff_replay and probe_anomalies, read-only)
                       -> web/setup.py: ScanSetup (start page, no target yet)
                          -> web/connection.py, web/model_check.py, web/bedrock_models.py (model test and Bedrock model list in a child process)
                       -> web/static/: index.html, app.js, app.css, icon.png
                          (built by `make viewer` from viewer/frontend/gui/)
```

## Key Modules

| Module | Purpose | Key symbols |
|--------|---------|-------------|
| `main.py` | Console entry; dispatches subcommands; picks headless, TUI or web GUI; completion summary and exit code | `main`, `warm_up_llm`, `findings_fail_build`, `display_completion_message`, `_fall_back_to_headless`, `_reserve_gui_port`, `_pick_run_to_resume` |
| `cli_args.py` | All scan flags (argparse) and resume handling | `parse_arguments`, `get_version`, `parse_skill_names`, `load_resume_state`, `terminal_attached` |
| `cli.py` | Headless scan driver | `run_cli`, `_resolve_sandbox_image` |
| `scan_setup.py` | Turns flags into a scan config; model and header checks | `prepare_run`, `build_targets_info`, `preflight_model_connection`, `check_header_safe_credentials`, `attach_workspace_mount`, `telemetry_start` |
| `environment.py` | Checks Docker and required env before a scan; tags the pinned sandbox image locally after the pull | `validate_environment`, `check_docker_installed`, `pull_docker_image` |
| `doctor.py` | `strix doctor`: checks Docker, sandbox image (and free disk space if it is not downloaded), run folder, graphical browser and git; exits 1 only when a scan cannot run; also used by `gui`, which offers to install a missing browser before anything else | `run_doctor`, `browser_check`, `has_browser`, `prepare_browser` |
| `interactive.py` | TUI entry used by `main` | `run_tui`, `InteractiveSetupUnavailableError` |
| `tui/runtime.py` | Scan session shared by the TUI and the web GUI; starts the Go TUI and the backend | `ScanSession`, `GoTuiRuntime`, `run_go_tui` |
| `tui/sidecar.py` | Locates and launches the Go binary; authenticates the socket | `tui_executable`, `child_environment`, `_authenticate_connection` |
| `tui/backend/server.py` | Serves run state to the Go TUI | `TuiBackendServer` |
| `tui/backend/controller.py`, `projection.py`, `protocol.py`, `messages.py` | Command handling, bounded state projections, wire envelope | `TuiController`, `terminal_projection`, `bounded_state_projection`, `envelope` |
| `tui/live_view.py`, `tui/history.py`, `tui/approval_history.py` | Live agent view, history and approval records | `TuiLiveView` |
| `report_cli.py` | `strix report` (html, pdf, docx) | `run_report`, `_export`, `_resolve` |
| `viewer/cli.py`, `viewer/server.py` | `strix view`: local web viewer | `run_view`, `bundle_dir`, `run_list_entry` |
| `web/cli.py` | Options of `strix gui` (`--port`, `--no-open`); the other argv is a scan line | `GuiOptions`, `parse_gui_options` |
| `web/runtime.py` | Keeps the scan running until quit; prints the link, opens the browser, stops the scan; closing a scan hands the port to the next process | `WebRuntime`, `close_run`, `run_web_gui` |
| `web/next_scan.py` | New scan: after a scan is closed, the first process keeps the port and starts a fresh `strix gui --worker` process per following scan; token, environment and listener go through its standard input, and its end-of-file stops the scan | `NextScan`, `Worker`, `serve_next_scans`, `_run_worker`, `_share`, `_take` |
| `web/server.py` | Loopback HTTP and WebSocket server; token check, Host and Origin checks, security headers, tab limit; `/report/<ticket>` serves the latest export | `WebServer`, `bind_loopback`, `MAX_TABS`, `_report` |
| `web/client.py` | One tab speaking the TUI protocol over a WebSocket; command allow list; `review.save` and `report.export` handled outside it; sends the event log last, in pieces | `WebClient`, `TabController`, `ALLOWED_COMMANDS`, `SHOWN_COLLECTIONS`, `_send_events`, `_handle_message` |
| `web/findings.py` | Adds the facts, CVSS reasons, checked evidence and locations to each finding for the page, with the report's own wording | `with_details` |
| `web/review.py` | The operator's status and note per finding and for the scan; stored in `~/.strix/reviews/` (owner-only), revision check against other tabs | `Review`, `save`, `for_report`, `_path` |
| `web/leads.py` | Leads for the page: access comparisons and unusual answers from `diff_replay` and `probe_anomalies`, with the state of each coverage row; hides credential-like query values; cached until the version changes | `leads`, `_leads_at`, `_lead`, `_access`, `_anomaly`, `_follow_up`, `_mask` |
| `web/retest.py` | Re-test rows for the page: one per finding of the earlier run, with its place (target, endpoint, method), its result and the id of the confirming finding of this scan; read only | `retest_source`, `retest_rows` |
| `tools/lead_changes.py` (outside `interface/`) | One number that changes whenever a stored lead or coverage row may have changed; the GUI compares it instead of all entries | `leads_changed`, `leads_version` |
| `web/export.py` | Builds an HTML, PDF or Word report in memory on request (notes only when asked), keeps the latest one for five minutes behind a random ticket | `ReportExport`, `build`, `find`, `KEEP_SECONDS` |
| `web/setup.py` | Start page for `strix gui` without a target: defaults, model test, sign-in (`setup.sign_in`), sign-out (`setup.sign_out`), targets, test accounts (saved at launch, with `--auth-profile` accounts), scope, brief, launch; one step at a time | `ScanSetup`, `SETUP_COMMANDS`, `_wanted_connection`, `_begin_sign_in`, `_begin_sign_out`, `_forget`, `_launch` |
| `web/profiles.py` | Test accounts of the start page: checks the entries so that no error repeats a secret, and saves them as an auth profile file in `~/.strix/auth-profiles` (random name, owner-only) | `profiles_from_page`, `save_profiles`, `_profile`, `_pairs` |
| `web/signin.py` | Sign-ins and sign-outs of the start page: AWS SSO for a profile in `~/.aws/config` (authorization code with PKCE and a `127.0.0.1` return address when the browser opens here, device code otherwise; tokens into `~/.aws/sso/cache`; sign-out ends the session at AWS and removes the token) and the ChatGPT sign-in on port 1455 (sign-out removes it from this computer) | `sign_in_to_aws`, `_browser_sign_in`, `sign_in_to_chatgpt`, `sign_out_of_aws`, `sign_out_of_chatgpt`, `sso_config` |
| `web/sign_in_again.py` | Sign-in pause during a scan: when the model's AWS SSO or ChatGPT sign-in is lost, one renewal at a time for any tab (same AWS flow as the start page), then the paused agents repeat their call; takes nothing from the page | `SignInAgain`, `SIGN_IN_COMMANDS` |
| `web/connection.py` | Model connection as environment values; key reuse per provider and address; side-model check; take-over of the environment at start; forgetting the model, key and address here and in the settings file | `Connection`, `connection_env`, `with_known_key`, `side_model_problem`, `adopt`, `forget` |
| `web/model_check.py` | Runs the model test and the Bedrock model list in a child process, keeps the next process ready, and prints the result as JSON | `ModelChecker`, `warm`, `ask`, `bedrock_models`, `main` |
| `web/bedrock_models.py` | Bedrock models of a profile and region for the start page's list: text models and cross-region inference profiles, with whether tool use is known; two AWS calls, no model cost | `list_bedrock_models`, `_usable_models` |
| `web/static/` | The built page (`index.html`, `app.js`, `app.css`) and the tab icon (`icon.png`); committed, holds no scan data | none (generated) |
| `viewer/frontend/gui/` | Page source: activity, chat, findings, leads, approvals, sign-in card, owl header; shares the viewer's tool renderers, not its network code | `App`, `Activity`, `Approvals`, `Findings`, `Leads` (`AccessRow`, `AnomalyCard`), `Retest` (`earlierOf`), `Notes` (`ReviewBox`, `ScanNotes`), `Report`, `SignIn` (`SignInCode`, `SignInAgain`), `store.ts` (`connect`, `receive`, `decide`, `sendMessage`, `buildReport`), `reviews.ts` (`editReview`, `flush`, `saveAllReviews`), `suggestions.ts` (`wordingFor`, `repliesFor`) |
| `viewer/auth.py`, `viewer/transcript.py`, `viewer/report_pdf.py` | Viewer sign-in state, transcript reading, PDF build and encryption | `read_auth`, `read_run_summary`, `build_run_state`, `encrypt_pdf` |
| `cloud/__init__.py` | `strix cloud` dispatcher | `run_cloud` |
| `cloud/spec.py` | Declares every REST operation as a CLI command | `P`, `Cmd` |
| `cloud/runner.py`, `render.py`, `http.py` | Runs commands, prints JSON or compact output, HTTP client | `request`, `api_token`, `app_url`, `emit` |
| `cloud/source_scan.py`, `source_upload.py` | Local source snapshot, digest approval, upload | `prepare_scan_source`, `prepare_source`, `SourceBundle` |
| `cloud/workspaces.py`, `session.py`, `billing.py`, `payment_proxy.py` | Workspace switch, session scopes, top-up, payment bridge | `run_workspace_use`, `run_session`, `run_topup`, `WalletUpstreamResponse` |
| `platform_cli.py`, `platform_identity.py` | `strix cloud login` device flow, stored record and local device identity | `run_login`, `read_record`, `save_record`, `read_or_create_identity` |
| `auth_cli.py` | `strix auth` OAuth-style login (default subcommand `login`); its local redirect server also receives the AWS browser sign-in of the web GUI | `run_auth`, `_try_start_callback_server` |
| `completions.py` | Shell completion for bash, zsh and fish | `run_completions`, `completion_candidates` |
| `update_check.py` | Update notice and install-method-aware upgrade command | `get_upgrade_command`, `is_binary_install`, `get_install_method` |
| `resume_picker.py` | Interactive run picker for `--resume` | `filter_runs`, `relative_time`, `translate_key` |
| `url_safety.py`, `terminal_text.py`, `utils.py` | URL checks, terminal sanitising, severity and token formatting | `is_safe_web_url`, `sanitize_terminal_text`, `format_token_count` |

## Scan Session

`ScanSession` (`tui/runtime.py`) owns one interactive scan: the run state, the live view, the state sync loop and the `TuiController`. `GoTuiRuntime` (TUI) and `WebRuntime` (`web/runtime.py`) are its front ends and run in the same process. A front end can register only one change callback on the controller, so `WebServer` listens once and wakes every tab, and `TabController` gives each tab the same state with a shorter command allow list.

## Data Flow

1. `main` parses argv. Subcommands return early; a scan builds `args` through `cli_args.parse_arguments`.
2. `scan_setup.prepare_run` resolves targets (`--target`, `--target-list`, `--workspace-file`), reads instruction files, checks scope flags, and writes the run record.
3. `preflight_model_connection` tests the model before the sandbox starts. `validate_environment` checks Docker.
4. Headless: `run_cli` calls `core/runner.py: run_strix_scan`; back in `main`, `display_completion_message` prints the summary and `findings_fail_build` maps findings to the exit code (`--fail-on`).
5. TUI: `run_tui` starts `TuiBackendServer` and launches the Go binary through `sidecar.py`; the Go side renders the run from protocol messages.
5a. Web GUI: `strix gui` reserves the port before Docker or a model is touched, then `run_web_gui` starts `WebServer`. Each browser tab authenticates with the token as its first WebSocket message, then receives state, the agents, findings, notes, leads and re-test collections, and finally the event log, newest first, in pieces (`WebClient._send_events`). Commands are limited to send message, stop agent, decide approval and quit. Without a target, the start page commands (test model, cancel, start scan) are also accepted, until the scan starts. Then the start page refuses them. Saving a status or note (`review.save`) and building a report (`report.export`) are handled by `TabController` outside that list; the report is then fetched from `/report/<ticket>` with no token.
6. `report`, `view` and `cloud` read the run directory or call the managed API; they never start a scan on their own (`cloud scans start` does, on the platform).

## Fork Features Here

- **Fork flags:** `--hard-scope`, `--scope-allow`, `--scope-passage`, `--scope-mode`, `--auth-profile`, `--secret`, `--retest`, `--rate-limit`, `--report-language`, `--cvss-version`, `--diff-base`, `--fail-on` (defined in `cli_args.py`).
- **Auth and secrets at the CLI:** `--secret` and `--auth-profile` are parsed in `cli_args.py`; `scan_setup.py` records only where each secret comes from (`env:`/`file:`), and `check_header_safe_credentials` rejects credentials that would break HTTP headers.
- **Report commands:** `report_cli.py` (`--format`, `--template`, `--strict`, `--no-encrypt`), `viewer/` (`strix view`).
- **Managed platform:** `cloud/` (`strix cloud ...`), `platform_cli.py` (`strix cloud login`), `auth_cli.py` (`strix auth`), `workspaces.py`, `billing.py`. Source uploads require digest approval (`--approve-sha256`).
- **Update check:** `update_check.py` (`--update`, `STRIX_NO_UPDATE_CHECK`, `STRIX_UPDATE_REQUIRE_CHECKSUM` via `REQUIRE_CHECKSUM_ENV`).
- **Terminal safety:** `terminal_text.py` and `url_safety.py` keep target output out of the terminal and reject unsafe URLs.
- **Web GUI (preview):** `web/` (`strix gui`), page source in `viewer/frontend/gui/`. Loopback only, token in the URL fragment and first WebSocket message, no cookies, strict CSP. Start page without a target (model test in a child process, key never sent back to the page). Live activity, chat with agents, findings with all their fields, approval notes, operator status and notes per finding (stored outside the run folder, in `~/.strix/reviews/`), report download (HTML, PDF, Word), a Leads view (read only, no tokens, nothing sent to the target; "Ask an agent to check" only prepares a message), and a re-test view for `--retest` runs (read only, no tokens; each earlier finding with its result, linked to the confirming finding of this scan). See [ADR-0013](../adr/0013-local-web-gui-shares-the-tui-session.md) and [ADR-0015](../adr/0015-operator-notes-live-outside-the-run-folder.md).

## External Dependencies

- `rich` - console output in headless mode and the side commands
- `requests` - platform and cloud HTTP
- `pydantic` - settings and cloud models
- `argparse` (stdlib) - all flag parsing

## Related Areas

- [core.md](core.md) - `run_strix_scan` and the scope policy that `scan_setup` feeds
- [report.md](report.md) - writers behind `strix report` and the viewer
- [runtime.md](runtime.md) - Docker checks in `environment.py`
- [INDEX.md](INDEX.md)
