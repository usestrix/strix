# Interface Codemap (`strix/interface`, Python side)

Generated: 2026-12-23 (1.48.0: Word template picked in a folder dialog (`FolderPicker.tsx`, `report.templates` in `web/folders.py`), its warnings shown after the download; 1.47.0: the native window of 1.44.0 to 1.46.0 is gone ([ADR-0028](../adr/0028-no-native-window-for-now.md)); its texts file is `gui/texts.json`; `remove_app_window` in `fork_update.py` removes its packages; 1.46.0: the page keeps the provider fixed in front of the model name; 1.45.2: the sandbox image is named `amberowl-sandbox`; 1.45.0: the server declares its commands and collections (`COMMANDS`, `COLLECTIONS` in `web/client.py`) and launch fields (`web/setup.py`) and answers `setup.check` (`web/start_check.py`); `tests/test_web_page_contract.py` compares the page with them; 1.43.0: a small tile of the start page opens in its own place (`useTiles` in `gui/Options.tsx`); 1.42.0: a Re-test button on an earlier scan's page opens the start page with its findings, targets, scope and rate limit (`web/retest_run.py`, `own_run` in `web/continue_run.py`); 1.41.0: the start page is laid out as tiles; small tiles for rate limit, report language, CVSS version, files, secrets, code changes only and skills (`web/options.py`, `Options.tsx`); typed secrets are saved in `~/.strix/secrets` when the scan starts; 1.40.0: the start page shows the folder of the scans and can change it (`web/folders.py`, `Folder.tsx`); each following scan runs in the chosen folder; 1.39.1: the installed package is named amberowl, `fork_update.py` and doctor handle the old strix-agent install; 1.39.0: Continue button on an unfinished stored scan, the start page then asks only for the model and an optional budget; one process per scan through a file lock; 1.38.0: Scans button with earlier scans of the folder, read-only past-scan tabs, optional scan name on the start page; web GUI re-test view, sign-in pause, model list for Bedrock and kept-ready model test added; 1.37.0: `cloud` commands, viewer sign-in and e-mail removed, `branding.py` added)

**Scope:** the Python side only, plus the web GUI page: its built files (`web/static/`) and their React source (`strix/interface/viewer/frontend/gui/`). The Bubble Tea TUI in Go (`strix/interface/tui/cmd`, `strix/interface/tui/internal`) and the React viewer front end (`strix/interface/viewer/frontend/src`) are not covered here.

**Purpose:** the command line: parses flags and subcommands, prepares a run (targets, scope, model check, workspace), starts the headless or TUI scan, and provides the side commands `report`, `view`, `doctor`, `auth`, `completions`, and the update check. It also runs a scan in the local web GUI (`gui`, preview).

**Entry Points:** `main` (`strix/interface/main.py`), `parse_arguments` (`strix/interface/cli_args.py`), `run_cli` (`strix/interface/cli.py`), `prepare_run` (`strix/interface/scan_setup.py`), `run_tui` (`strix/interface/interactive.py`), `run_web_gui` (`strix/interface/web/runtime.py`)

## Architecture

```
strix (console script) -> interface/main.py: main
  argv[1] == "view"        -> viewer/cli.py: run_view
  argv[1] == "report"      -> report_cli.py: run_report
  argv[1] == "auth"        -> auth_cli.py: run_auth
  argv[1] == "completions" -> completions.py: run_completions
  argv[1] == "gui"         -> web/cli.py: parse_gui_options (the rest is a scan line)
  otherwise                -> cli_args.parse_arguments
       -> scan_setup.prepare_run (targets, scope, workspace)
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
                       -> web/run_list.py, web/past_runs.py (Scans list; a tab for an earlier scan)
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
| `scan_setup.py` | Turns flags into a scan config; model and header checks | `prepare_run`, `build_targets_info`, `preflight_model_connection`, `check_header_safe_credentials`, `attach_workspace_mount`, `telemetry_start` (a no-op, see `strix/telemetry/README.md`) |
| `environment.py` | Checks Docker and required env before a scan; names a former download or builds the default sandbox image, and tags a pinned `STRIX_IMAGE` locally after the pull | `validate_environment`, `check_docker_installed`, `pull_docker_image`, `_provide_default_image` |
| `doctor.py` | `strix doctor`: checks Docker, sandbox image (and free disk space if it is not built or downloaded yet), run folder, graphical browser and git; adds a note with the command that removes an unused `strix-agent` pipx install from before the rename; exits 1 only when a scan cannot run; also used by `gui`, which offers to install a missing browser before anything else | `run_doctor`, `browser_check`, `has_browser`, `prepare_browser`, `_former_install_check` |
| `fork_update.py` | Update notice and `amberowl --update` for this fork: reads `FORK_VERSION` on `main`; a git checkout gets `git pull --ff-only`; pipx, uv tool and pip installs are reinstalled under the `amberowl` package name; names the unused `strix-agent` pipx install to remove | `self_update`, `get_available_update`, `get_upgrade_command`, `former_install`, `run_package_update` |
| `interactive.py` | TUI entry used by `main` | `run_tui`, `InteractiveSetupUnavailableError` |
| `tui/runtime.py` | Scan session shared by the TUI and the web GUI; starts the Go TUI and the backend | `ScanSession`, `GoTuiRuntime`, `run_go_tui` |
| `tui/sidecar.py` | Locates and launches the Go binary; authenticates the socket | `tui_executable`, `child_environment`, `_authenticate_connection` |
| `tui/backend/server.py` | Serves run state to the Go TUI | `TuiBackendServer` |
| `tui/backend/controller.py`, `projection.py`, `protocol.py`, `messages.py` | Command handling, bounded state projections, wire envelope | `TuiController`, `terminal_projection`, `bounded_state_projection`, `envelope` |
| `tui/live_view.py`, `tui/history.py`, `tui/approval_history.py` | Live agent view, history and approval records | `TuiLiveView` |
| `report_cli.py` | `strix report` (html, pdf, docx) | `run_report`, `_export`, `_resolve` |
| `viewer/cli.py`, `viewer/server.py` | `strix view`: local web viewer (no sign-in; PDF download of finished runs) | `run_view`, `bundle_dir`, `run_list_entry` |
| `web/cli.py` | Options of `strix gui` (`--port`, `--no-open`); the other argv is a scan line | `GuiOptions`, `parse_gui_options` |
| `web/runtime.py` | Keeps the scan running until quit; prints the link, opens the browser, stops the scan; closing a scan hands the port to the next process | `WebRuntime`, `close_run`, `run_web_gui` |
| `web/next_scan.py` | New scan: after a scan is closed, the first process keeps the port and starts a fresh `strix gui --worker` process per following scan; token, environment, listener and the chosen folder go through its standard input, and the child starts in the home folder and changes to that folder once it runs; its end-of-file stops the scan | `NextScan`, `Worker`, `serve_next_scans`, `_run_worker`, `_share`, `_take` |
| `web/server.py` | Loopback HTTP and WebSocket server; token check, Host and Origin checks, security headers, tab limit; a tab may name an earlier scan (`run` after the token) and gets a `PastTab`; `/report/<ticket>` serves the latest export | `WebServer`, `bind_loopback`, `MAX_TABS`, `_report`, `_serve_tab`, `_authorize` |
| `web/client.py` | One tab speaking the TUI protocol over a WebSocket; `COMMANDS` (what the page may ask; others are refused) and `COLLECTIONS` declared here; `review.save` and `report.export` handled outside it; sends the event log last, in pieces | `WebClient`, `TabController`, `COMMANDS`, `COLLECTIONS`, `SHOWN_COLLECTIONS`, `_send_events`, `_handle_message` |
| `web/findings.py` | Adds the facts, CVSS reasons, checked evidence and locations to each finding for the page, with the report's own wording | `with_details` |
| `web/review.py` | The operator's status and note per finding and for the scan; stored in `~/.strix/reviews/` (owner-only), revision check against other tabs; a save first re-reads the file, so notes of another amberowl with the same scan open are kept | `Review`, `save`, `for_report`, `_path`, `_load` |
| `web/leads.py` | Leads for the page: access comparisons and unusual answers from `diff_replay` and `probe_anomalies`, with the state of each coverage row; hides credential-like query values; cached until the version changes | `leads`, `_leads_at`, `_lead`, `_access`, `_anomaly`, `_follow_up`, `_mask` |
| `web/run_list.py` | Scans of the current folder for the Scans list, newest first, at most 500, with the current scan marked; read from `strix/report/runs.py` | `list_runs`, `MAX_RUNS` |
| `web/past_runs.py` | An earlier scan shown read-only: looked up by name in the current folder, loaded once from its files (active agents shown as stopped), shared by the tabs that show it; open scans are kept by their folder, so a name in two folders can be open twice; a tab accepts only notes, status, `runs.list` and export; the scan that runs is not touched | `PastRun`, `PastRuns`, `PastTab`, `_stored_leads`, `_stored_retest` |
| `web/folders.py` | Folder choice of the start page, before a scan starts: lists the folders of a path (no hidden ones, no scan folders, with the number of scans), checks a path and write access, creates one new folder by name, and changes the working directory of the idle process (`os.chdir`); also lists the folders and `.docx` files for the Word template (`report.templates`, no hidden or `~$` files) and remembers the last one in `~/.strix/report-template.json` | `list_folders`, `list_templates`, `last_template`, `remember_template`, `usable_folder`, `work_in` |
| `web/retest.py` | Re-test rows for the page: one per finding of the earlier run, with its place (target, endpoint, method), its result and the id of the confirming finding of this scan; read only | `retest_source`, `retest_rows` |
| `tools/lead_changes.py` (outside `interface/`) | One number that changes whenever a stored lead or coverage row may have changed; the GUI compares it instead of all entries | `leads_changed`, `leads_version` |
| `web/export.py` | Builds an HTML, PDF or Word report in memory on request (notes only when asked), keeps the latest one for five minutes behind a random ticket | `ReportExport`, `build`, `find`, `KEEP_SECONDS` |
| `web/setup.py` | Start page for `strix gui` without a target: defaults, model test, sign-in (`setup.sign_in`), sign-out (`setup.sign_out`), continue a stored scan (`setup.stored_scan` shows it, `resume` in `setup.launch` starts it), re-test an earlier scan (`setup.retest_scan` shows its findings, `retest` in `setup.launch` starts it), targets, test accounts (saved at launch, with `--auth-profile` accounts), scope, brief, optional scan name (`chosen_run_name`, folder name at launch), launch; one step at a time; folder choice (`folder.list`, `folder.open`, `web/folders.py`); `LAUNCH_FIELDS` (`CONTINUE_FIELDS` for a continued scan) list the fields a start may send, an unknown one is refused; `setup.check` is answered by `start_check.py` | `ScanSetup`, `SETUP_COMMANDS`, `LAUNCH_FIELDS`, `CONTINUE_FIELDS`, `_refuse_unknown_fields`, `_wanted_connection`, `_begin_sign_in`, `_begin_sign_out`, `_forget`, `_launch` |
| `web/start_check.py` | What is still missing before a scan can start (`setup.check`); sends only whether a password or secret is set, never its value; the launch checks everything again | `check_start`, `is_tested` |
| `web/options.py` | Small tiles of the start page (rate limit, report language, CVSS version, files, secrets, code changes only, skills): checked as the command line checks them, command line values given to the page, typed secrets saved at start as one owner-only file each in `~/.strix/secrets` (removed again when the start fails) | `defaults`, `chosen`, `secrets_from_page`, `save_secrets`, `remove_secrets` |
| `web/continue_run.py` | Continue a stored scan from the start page: refuses a scan that `core/own_runs.py` does not note as this amberowl's own with unchanged settings, and the other refusals (completed, no targets or workspace mount, copied repository not in its place, no agent state); describes what the scan uses again (targets, folders, files, accounts, secret sources, scope, rate limit, depth, brief, spent cost); builds the options of the scan with the model tested on the page, keeping an enforced scope and a lower rate limit from the command line; `own_run` is the ownership check, also used by the re-test | `describe`, `continued_args`, `own_run`, `_checked`, `_OF_THE_SCAN` |
| `web/retest_run.py` | Re-test of an earlier scan from the start page: only a scan that `own_run` (in `continue_run.py`) accepts; its findings are loaded with `load_retest_source` (`core/retest.py`) and checked again right before the start; describes the findings, targets, scope, rate limit, and whether the scan used test accounts or secrets (these are not taken over); the folder is that of the scan | `describe_retest`, `source_of` |
| `web/profiles.py` | Test accounts of the start page: checks the entries so that no error repeats a secret, and saves them as an auth profile file in `~/.strix/auth-profiles` (random name, owner-only) | `profiles_from_page`, `save_profiles`, `_profile`, `_pairs` |
| `web/signin.py` | Sign-ins and sign-outs of the start page: AWS SSO for a profile in `~/.aws/config` (authorization code with PKCE and a `127.0.0.1` return address when the browser opens here, device code otherwise; tokens into `~/.aws/sso/cache`; sign-out ends the session at AWS and removes the token) and the ChatGPT sign-in on port 1455 (sign-out removes it from this computer) | `sign_in_to_aws`, `_browser_sign_in`, `sign_in_to_chatgpt`, `sign_out_of_aws`, `sign_out_of_chatgpt`, `sso_config` |
| `web/sign_in_again.py` | Sign-in pause during a scan: when the model's AWS SSO or ChatGPT sign-in is lost, one renewal at a time for any tab (same AWS flow as the start page), then the paused agents repeat their call; takes nothing from the page | `SignInAgain`, `SIGN_IN_COMMANDS` |
| `web/connection.py` | Model connection as environment values; key reuse per provider and address; side-model check; take-over of the environment at start; forgetting the model, key and address here and in the settings file | `Connection`, `connection_env`, `with_known_key`, `side_model_problem`, `adopt`, `forget` |
| `web/model_check.py` | Runs the model test and the Bedrock model list in a child process, keeps the next process ready, and prints the result as JSON | `ModelChecker`, `warm`, `ask`, `bedrock_models`, `main` |
| `web/bedrock_models.py` | Bedrock models of a profile and region for the start page's list: text models and cross-region inference profiles, with whether tool use is known; two AWS calls, no model cost | `list_bedrock_models`, `_usable_models` |
| `web/static/` | The built page (`index.html`, `app.js`, `app.css`) and the tab icon (`icon.png`); committed, holds no scan data | none (generated) |
| `viewer/frontend/gui/` | Page source: activity, chat, findings, leads, approvals, sign-in card, owl header, Scans list (`Runs.tsx`); folder choice (`Folder.tsx`, `Folder`); folder dialog shared by the start page and the Word template choice (`FolderPicker.tsx`, `FolderPicker`); start page tiles (`Options.tsx`, `Options`, `draftOf`, `optionsAsSent`, `optionsMissing`); its texts in `texts.json` (`texts.ts`); shares the viewer's tool renderers, not its network code | `App`, `Activity`, `texts`, `Approvals`, `Findings`, `Leads` (`AccessRow`, `AnomalyCard`), `Runs` (`runStatus`), `Retest` (`earlierOf`), `Notes` (`ReviewBox`, `ScanNotes`), `Report`, `FolderPicker`, `SignIn` (`SignInCode`, `SignInAgain`), `store.ts` (`connect`, `receive`, `decide`, `sendMessage`, `buildReport`), `reviews.ts` (`editReview`, `flush`, `saveAllReviews`), `suggestions.ts` (`wordingFor`, `repliesFor`) |
| `viewer/transcript.py`, `viewer/report_pdf.py` | Transcript reading, PDF build (the viewer's download is not encrypted) and encryption (`report --format pdf`, the web GUI) | `build_run_state`, `read_run_summary`, `generate_report_pdf`, `encrypt_pdf` |
| `auth_cli.py` | `strix auth` OAuth-style login (default subcommand `login`); its local redirect server also receives the AWS browser sign-in of the web GUI | `run_auth`, `_try_start_callback_server` |
| `branding.py` | The name people see (`amberowl`) and the command shown in hints, which follows how the program was started; packages, settings and variables keep `strix` | `APP_NAME`, `PANEL_TITLE`, `PROJECT_URL`, `command` |
| `completions.py` | Shell completion for bash, zsh and fish | `run_completions`, `completion_candidates` |
| `update_check.py` | Update notice and install-method-aware upgrade command | `get_upgrade_command`, `is_binary_install`, `get_install_method` |
| `resume_picker.py` | Interactive run picker for `--resume` | `filter_runs`, `relative_time`, `translate_key` |
| `terminal_text.py`, `utils.py` | Terminal sanitising, severity and token formatting | `sanitize_terminal_text`, `format_token_count` |

## Scan Session

`ScanSession` (`tui/runtime.py`) owns one interactive scan: the run state, the live view, the state sync loop and the `TuiController`. `GoTuiRuntime` (TUI) and `WebRuntime` (`web/runtime.py`) are its front ends and run in the same process. A front end can register only one change callback on the controller, so `WebServer` listens once and wakes every tab, and `TabController` gives each tab the same state with a shorter command allow list.

## Data Flow

1. `main` parses argv. Subcommands return early; a scan builds `args` through `cli_args.parse_arguments`.
2. `scan_setup.prepare_run` resolves targets (`--target`, `--target-list`, `--workspace-file`), reads instruction files, checks scope flags, and writes the run record.
3. `preflight_model_connection` tests the model before the sandbox starts. `validate_environment` checks Docker.
4. Headless: `run_cli` calls `core/runner.py: run_strix_scan`; back in `main`, `display_completion_message` prints the summary and `findings_fail_build` maps findings to the exit code (`--fail-on`).
5. TUI: `run_tui` starts `TuiBackendServer` and launches the Go binary through `sidecar.py`; the Go side renders the run from protocol messages.
5a. Web GUI: `strix gui` reserves the port before Docker or a model is touched, then `run_web_gui` starts `WebServer`. Each browser tab authenticates with the token as its first WebSocket message, then receives state, the agents, findings, notes, leads and re-test collections, and finally the event log, newest first, in pieces (`WebClient._send_events`). Commands are limited to send message, stop agent, decide approval and quit. Without a target, the start page commands (test model, cancel, start scan) are also accepted, until the scan starts. Then the start page refuses them. Saving a status or note (`review.save`) and building a report (`report.export`) are handled by `TabController` outside that list; the report is then fetched from `/report/<ticket>` with no token.
6. `report` and `view` read the run directory; they never start a scan on their own.

## Fork Features Here

- **Fork flags:** `--hard-scope`, `--scope-allow`, `--scope-passage`, `--scope-mode`, `--auth-profile`, `--secret`, `--retest`, `--rate-limit`, `--report-language`, `--cvss-version`, `--checks`, `--diff-base`, `--fail-on` (defined in `cli_args.py`).
- **Auth and secrets at the CLI:** `--secret` and `--auth-profile` are parsed in `cli_args.py`; `scan_setup.py` records only where each secret comes from (`env:`/`file:`), and `check_header_safe_credentials` rejects credentials that would break HTTP headers. Secrets typed on the start page are written by `web/options.py` (`save_secrets`) when the scan starts, as `file:` sources.
- **Report commands:** `report_cli.py` (`--format`, `--template`, `--strict`, `--no-encrypt`), `viewer/` (`strix view`).
- **Names and servers:** the name shown comes from `branding.py`. amberowl sends no usage data and has no managed platform; `telemetry/` only keeps no-op calls so upstream changes still merge (see [ADR-0020](../adr/0020-no-strix-name-and-no-strix-servers.md)).
- **Update check:** `update_check.py` (`--update`, `STRIX_NO_UPDATE_CHECK`, `STRIX_UPDATE_REQUIRE_CHECKSUM` via `REQUIRE_CHECKSUM_ENV`).
- **Terminal safety:** `terminal_text.py` keeps target output out of the terminal.
- **Web GUI (preview):** `web/` (`strix gui`), page source in `viewer/frontend/gui/`. Loopback only, token in the URL fragment and first WebSocket message, no cookies, strict CSP. Start page without a target (model test in a child process, key never sent back to the page). Live activity, chat with agents, findings with all their fields, approval notes, operator status and notes per finding (stored outside the run folder, in `~/.strix/reviews/`), report download (HTML, PDF, Word), a Leads view (read only, no tokens, nothing sent to the target; "Ask an agent to check" only prepares a message), a re-test view for `--retest` runs (read only, no tokens; each earlier finding with its result, linked to the confirming finding of this scan), and a Scans button that lists the scans of the folder and opens an earlier one read-only (notes and status still editable there). An unfinished earlier scan has a Continue button (`continue_run.py`): the start page then asks for the model and an optional budget, shows what the scan uses again and starts it with its own options. Only a scan that amberowl noted as its own, with unchanged settings, can be continued there. See [ADR-0021](../adr/0021-only-own-scans-continue-in-the-gui.md).
- **One process per scan:** `strix/core/run_lock.py` takes a file lock on the scan's `.state/in-use.lock` when a new scan is saved and when `--resume` or a continued scan starts (`scan_setup.py`, `web/setup.py`); a second amberowl is refused. The lock is released when the scan's process ends. See [ADR-0022](../adr/0022-one-process-per-scan-by-file-lock.md). See [ADR-0013](../adr/0013-local-web-gui-shares-the-tui-session.md) and [ADR-0015](../adr/0015-operator-notes-live-outside-the-run-folder.md).

## External Dependencies

- `rich` - console output in headless mode and the side commands
- `requests` - HTTP for the update check and self-update
- `pydantic` - settings
- `argparse` (stdlib) - all flag parsing

## Related Areas

- [core.md](core.md) - `run_strix_scan` and the scope policy that `scan_setup` feeds
- [report.md](report.md) - writers behind `strix report` and the viewer
- [runtime.md](runtime.md) - Docker checks in `environment.py`
- [INDEX.md](INDEX.md)
