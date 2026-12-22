# Interface Codemap (`strix/interface`, Python side)

Generated: 2026-12-17

**Scope:** the Python side only. The Bubble Tea TUI in Go (`strix/interface/tui/cmd`, `strix/interface/tui/internal`) and the React viewer front end (`strix/interface/viewer/frontend/src`) are not covered here.

**Purpose:** the command line: parses flags and subcommands, prepares a run (targets, scope, model check, workspace), starts the headless or TUI scan, and provides the side commands `report`, `viewer`, `cloud`, `login`/`auth`, `completions`, and the update check.

**Entry Points:** `main` (`strix/interface/main.py`), `parse_arguments` (`strix/interface/cli_args.py`), `run_cli` (`strix/interface/cli.py`), `prepare_run` (`strix/interface/scan_setup.py`), `run_tui` (`strix/interface/interactive.py`)

## Architecture

```
strix (console script) -> interface/main.py: main
  argv[1] == "view"        -> viewer/cli.py: run_view
  argv[1] == "report"      -> report_cli.py: run_report
  argv[1] == "auth"        -> auth_cli.py: run_auth
  argv[1] == "completions" -> completions.py: run_completions
  argv[1] == "cloud"       -> cloud/__init__.py: run_cloud
  otherwise                -> cli_args.parse_arguments
       -> scan_setup.prepare_run (targets, scope, workspace, telemetry)
       -> preflight_model_connection / preflight_request (scan_setup.py)
       -> headless:  cli.py: run_cli    -> core/runner.py: run_strix_scan
       -> TUI:       interactive.py: run_tui -> tui/runtime.py: GoTuiRuntime
                       -> tui/sidecar.py launches the Go binary
                       -> tui/backend/server.py: TuiBackendServer (protocol to Go)
```

## Key Modules

| Module | Purpose | Key symbols |
|--------|---------|-------------|
| `main.py` | Console entry; dispatches subcommands; picks headless or TUI; completion summary and exit code | `main`, `warm_up_llm`, `findings_fail_build`, `display_completion_message`, `_fall_back_to_headless`, `_pick_run_to_resume` |
| `cli_args.py` | All scan flags (argparse) and resume handling | `parse_arguments`, `get_version`, `parse_skill_names`, `load_resume_state`, `terminal_attached` |
| `cli.py` | Headless scan driver | `run_cli`, `_resolve_sandbox_image` |
| `scan_setup.py` | Turns flags into a scan config; model and header checks | `prepare_run`, `build_targets_info`, `preflight_model_connection`, `check_header_safe_credentials`, `attach_workspace_mount`, `telemetry_start` |
| `environment.py` | Checks Docker and required env before a scan; tags the pinned sandbox image locally after the pull | `validate_environment`, `check_docker_installed`, `pull_docker_image` |
| `interactive.py` | TUI entry used by `main` | `run_tui`, `InteractiveSetupUnavailableError` |
| `tui/runtime.py` | Starts the Go TUI and the backend | `GoTuiRuntime`, `run_go_tui` |
| `tui/sidecar.py` | Locates and launches the Go binary; authenticates the socket | `tui_executable`, `child_environment`, `_authenticate_connection` |
| `tui/backend/server.py` | Serves run state to the Go TUI | `TuiBackendServer` |
| `tui/backend/controller.py`, `projection.py`, `protocol.py`, `messages.py` | Command handling, bounded state projections, wire envelope | `TuiController`, `terminal_projection`, `bounded_state_projection`, `envelope` |
| `tui/live_view.py`, `tui/history.py`, `tui/approval_history.py` | Live agent view, history and approval records | `TuiLiveView` |
| `report_cli.py` | `strix report` (html, pdf, docx) | `run_report`, `_export`, `_resolve` |
| `viewer/cli.py`, `viewer/server.py` | `strix view`: local web viewer | `run_view`, `bundle_dir`, `run_list_entry` |
| `viewer/auth.py`, `viewer/transcript.py`, `viewer/report_pdf.py` | Viewer sign-in state, transcript reading, PDF build and encryption | `read_auth`, `read_run_summary`, `build_run_state`, `encrypt_pdf` |
| `cloud/__init__.py` | `strix cloud` dispatcher | `run_cloud` |
| `cloud/spec.py` | Declares every REST operation as a CLI command | `P`, `Cmd` |
| `cloud/runner.py`, `render.py`, `http.py` | Runs commands, prints JSON or compact output, HTTP client | `request`, `api_token`, `app_url`, `emit` |
| `cloud/source_scan.py`, `source_upload.py` | Local source snapshot, digest approval, upload | `prepare_scan_source`, `prepare_source`, `SourceBundle` |
| `cloud/workspaces.py`, `session.py`, `billing.py`, `payment_proxy.py` | Workspace switch, session scopes, top-up, payment bridge | `run_workspace_use`, `run_session`, `run_topup`, `WalletUpstreamResponse` |
| `platform_cli.py`, `platform_identity.py` | `strix cloud login` device flow, stored record and local device identity | `run_login`, `read_record`, `save_record`, `read_or_create_identity` |
| `auth_cli.py` | `strix auth` OAuth-style login (default subcommand `login`) | `run_auth` |
| `completions.py` | Shell completion for bash, zsh and fish | `run_completions`, `completion_candidates` |
| `update_check.py` | Update notice and install-method-aware upgrade command | `get_upgrade_command`, `is_binary_install`, `get_install_method` |
| `resume_picker.py` | Interactive run picker for `--resume` | `filter_runs`, `relative_time`, `translate_key` |
| `url_safety.py`, `terminal_text.py`, `utils.py` | URL checks, terminal sanitising, severity and token formatting | `is_safe_web_url`, `sanitize_terminal_text`, `format_token_count` |

## Data Flow

1. `main` parses argv. Subcommands return early; a scan builds `args` through `cli_args.parse_arguments`.
2. `scan_setup.prepare_run` resolves targets (`--target`, `--target-list`, `--workspace-file`), reads instruction files, checks scope flags, and writes the run record.
3. `preflight_model_connection` tests the model before the sandbox starts. `validate_environment` checks Docker.
4. Headless: `run_cli` calls `core/runner.py: run_strix_scan`; back in `main`, `display_completion_message` prints the summary and `findings_fail_build` maps findings to the exit code (`--fail-on`).
5. TUI: `run_tui` starts `TuiBackendServer` and launches the Go binary through `sidecar.py`; the Go side renders the run from protocol messages.
6. `report`, `view` and `cloud` read the run directory or call the managed API; they never start a scan on their own (`cloud scans start` does, on the platform).

## Fork Features Here

- **Fork flags:** `--hard-scope`, `--scope-allow`, `--scope-passage`, `--scope-mode`, `--auth-profile`, `--secret`, `--retest`, `--rate-limit`, `--report-language`, `--cvss-version`, `--diff-base`, `--fail-on` (defined in `cli_args.py`).
- **Auth and secrets at the CLI:** `--secret` and `--auth-profile` are parsed in `cli_args.py`; `scan_setup.py` records only where each secret comes from (`env:`/`file:`), and `check_header_safe_credentials` rejects credentials that would break HTTP headers.
- **Report commands:** `report_cli.py` (`--format`, `--template`, `--strict`, `--no-encrypt`), `viewer/` (`strix view`).
- **Managed platform:** `cloud/` (`strix cloud ...`), `platform_cli.py` (`strix cloud login`), `auth_cli.py` (`strix auth`), `workspaces.py`, `billing.py`. Source uploads require digest approval (`--approve-sha256`).
- **Update check:** `update_check.py` (`--update`, `STRIX_NO_UPDATE_CHECK`, `STRIX_UPDATE_REQUIRE_CHECKSUM` via `REQUIRE_CHECKSUM_ENV`).
- **Terminal safety:** `terminal_text.py` and `url_safety.py` keep target output out of the terminal and reject unsafe URLs.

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
