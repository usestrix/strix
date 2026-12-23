#!/usr/bin/env python3
"""
Strix Agent Interface
"""

import argparse
import asyncio
import contextlib
import logging
import os
import secrets
import socket
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from strix.config import codex, load_settings, persist_current
from strix.core.paths import RUNS_DIR_NAME, run_dir_for
from strix.interface.branding import PANEL_TITLE, PROJECT_URL, command
from strix.interface.cli_args import (
    FAIL_ON_SEVERITIES,
    ResumeError,
    instruction_size_note,
    load_resume_state,
    parse_arguments,
    resume_run_list_message,
    terminal_attached,
)
from strix.interface.environment import (
    check_docker_installed,
    pull_docker_image,
    validate_environment,
)
from strix.interface.fork_update import (
    notify_update,
    prompt_update_if_available,
    start_background_check,
)
from strix.interface.interactive import (
    InteractiveInterfaceExitedError,
    InteractiveSetupUnavailableError,
    run_tui,
)
from strix.interface.scan_setup import (
    ModelConnectionError,
    preflight_model_connection,
    preflight_request,
    prepare_run,
    telemetry_start,
)
from strix.interface.update_check import is_binary_install, restart_after_update
from strix.interface.utils import (
    build_final_stats_text,
)
from strix.llm.warmup import start_import_warmup, wait_for_import_warmup
from strix.telemetry import posthog, report_error, scarf, set_scan_phase
from strix.telemetry.logging import setup_console_logging


if TYPE_CHECKING:
    from strix.interface.app_window import AppWindow


logger = logging.getLogger(__name__)

_ROOT_SUBCOMMAND_HELP = """
Additional commands:
  {command} auth ...           Manage model-subscription sign-in
  {command} gui [-t TARGET]    Set up, run and follow a scan in a local web GUI (preview)
  {command} app [-t TARGET]    The same in a window of its own (preview, installed separately)
  {command} doctor             Check Docker, browser and what else a scan needs
  {command} view [RUN]         View a completed or running scan
  {command} report [RUN]       Export a run's report as HTML or PDF
  {command} completions SHELL  Generate zsh, bash, or fish tab completion
"""


def _exception_messages(exc: BaseException) -> tuple[str, ...]:
    messages: list[str] = []
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        messages.append(str(current))
        if current.__cause__ is not None:
            stack.append(current.__cause__)
        if current.__context__ is not None:
            stack.append(current.__context__)
    return tuple(messages)


def _subscription_error_hint(exc: BaseException) -> str | None:
    """Return an actionable hint for a known ChatGPT-subscription error, or None."""
    if not codex.subscription_model(load_settings().llm.model):
        return None
    joined = " ".join(_exception_messages(exc)).lower()
    if "not supported when using codex with a chatgpt account" in joined:
        return (
            "This model isn't available on your ChatGPT subscription. "
            "Set STRIX_LLM to a model your plan includes (e.g. chatgpt/gpt-5.4)."
        )
    if (
        "error code: 401" in joined
        or "http 401" in joined
        or "unauthorized" in joined
        or "invalid_grant" in joined
    ):
        return (
            "Your ChatGPT sign-in has expired or was revoked. Sign in again:\n"
            f"  {command()} auth login chatgpt"
        )
    return None


async def warm_up_llm() -> str:
    """Ask the configured models one tiny question. Returns the main model's answer."""
    from strix.config.models import (
        configure_sdk_model_defaults,
        is_known_openai_bare_model,
    )

    console = Console()
    logger.info("Warming up LLM connection")

    raw_model = ""
    try:
        settings = load_settings()
        configure_sdk_model_defaults(settings)
        llm = settings.llm
        raw_model = (llm.model or "").strip()
        if (
            raw_model
            and "/" not in raw_model
            and not is_known_openai_bare_model(raw_model)
            and not llm.api_base
        ):
            warn_text = Text()
            warn_text.append("UNKNOWN MODEL NAME", style="bold yellow")
            warn_text.append("\n\n", style="white")
            warn_text.append(f"'{raw_model}'", style="bold cyan")
            warn_text.append(
                " is not a known OpenAI model. Bare names route to OpenAI by default.\n"
                "If you meant a non-OpenAI provider, use the '",
                style="white",
            )
            warn_text.append("<provider>/<model>", style="bold cyan")
            warn_text.append(
                "' form, e.g. 'anthropic/claude-opus-4-7', 'deepseek/deepseek-v4-pro'.",
                style="white",
            )
            console.print(
                Panel(
                    warn_text,
                    title=PANEL_TITLE,
                    title_align="left",
                    border_style="yellow",
                    padding=(1, 2),
                ),
            )
            sys.exit(1)

        answer = await preflight_model_connection(raw_model, settings=settings)
        logger.info("LLM warm-up succeeded for model %s", (llm.model or "").strip())

        if settings.dedupe.model:
            from strix.report.dedupe import resolve_dedupe_model

            dedupe_model = settings.dedupe.model.strip()
            raw_model = dedupe_model
            deduper = resolve_dedupe_model(settings.dedupe, dedupe_model)
            # A dedicated dedupe model may route to another provider, which must
            # never receive the main endpoint's headers or body fields; it has
            # its own DEDUPE_LLM_EXTRA_HEADERS and DEDUPE_LLM_EXTRA_BODY.
            await preflight_request(
                deduper,
                model_name=dedupe_model,
                extra_headers=settings.dedupe.extra_headers,
                extra_body=settings.dedupe.extra_body,
                timeout=llm.preflight_timeout,
                api_base_setting="DEDUPE_LLM_API_BASE",
            )
            logger.info("LLM warm-up succeeded for dedupe model %s", dedupe_model)
        return answer  # noqa: TRY300

    except ModelConnectionError:
        logger.debug("Model route warm-up failed", exc_info=True)
        raise
    except Exception as exc:
        logger.debug("LLM warm-up failed", exc_info=True)
        raise ModelConnectionError(raw_model, exc) from exc


def _print_artifact_errors(console: Console, errors: dict[str, str]) -> None:
    """Warn that some output files are missing or stale, so the run is not read as complete."""
    console.print(
        f"[bold #eab308]Warning:[/] {len(errors)} output file(s) could not be written; "
        "they may be missing or out of date:",
        highlight=False,
    )
    for name, error in sorted(errors.items()):
        console.print(f"  {name}: {error}", markup=False, highlight=False)
    console.print("Details are in run.json under artifact_errors.", style="dim")
    console.print()


def display_completion_message(args: argparse.Namespace, results_path: Path) -> None:
    from strix.report.state import get_global_report_state

    console = Console()
    report_state = get_global_report_state()

    scan_completed = False
    if report_state:
        scan_completed = report_state.run_record.get("status") == "completed"

    completion_text = Text()
    if scan_completed:
        completion_text.append("Penetration test completed", style="bold #22c55e")
    else:
        completion_text.append("SESSION ENDED", style="bold #eab308")

    target_text = Text()
    target_text.append("Target", style="dim")
    target_text.append("  ")
    if len(args.targets_info) == 1:
        target_text.append(args.targets_info[0]["original"], style="bold white")
    else:
        target_text.append(f"{len(args.targets_info)} targets", style="bold white")
        for target_info in args.targets_info:
            target_text.append("\n        ")
            target_text.append(target_info["original"], style="white")

    stats_text = build_final_stats_text(report_state)

    panel_parts: list[Text | str] = [completion_text, "\n\n", target_text]

    if stats_text.plain:
        panel_parts.extend(["\n", stats_text])

    results_text = Text()
    results_text.append("\n")
    results_text.append("Output", style="dim")
    results_text.append("  ")
    results_text.append(str(results_path), style="#60a5fa")
    panel_parts.extend(["\n", results_text])

    view_text = Text()
    view_text.append("\n")
    view_text.append("View", style="dim")
    view_text.append("    ")
    view_text.append(f"{command()} view {args.run_name}", style="#22c55e")
    panel_parts.extend(["\n", view_text])

    if not scan_completed:
        resume_text = Text()
        resume_text.append("\n")
        resume_text.append("Resume", style="dim")
        resume_text.append("  ")
        resume_text.append(f"{command()} --resume {args.run_name}", style="#22c55e")
        panel_parts.extend(["\n", resume_text])

    panel_content = Text.assemble(*panel_parts)

    border_style = "#22c55e" if scan_completed else "#eab308"

    panel = Panel(
        panel_content,
        title=PANEL_TITLE,
        title_align="left",
        border_style=border_style,
        padding=(1, 2),
    )

    console.print("\n")
    console.print(panel)
    console.print()
    if report_state and report_state.artifact_errors:
        _print_artifact_errors(console, report_state.artifact_errors)
    console.print(f"[#60a5fa]{PROJECT_URL}[/]")
    console.print()
    if not args.non_interactive:
        notify_update(console)


def findings_fail_build(reports: list[dict[str, Any]], fail_on: str | None) -> bool:
    """Whether headless findings should exit 2 under the ``--fail-on`` threshold.

    With no threshold any vulnerability fails; informational findings
    (``info``/``none``, e.g. a dependency CVE nobody proved exploitable) do
    not, because they are no proof of a vulnerability. ``--fail-on info``
    gates on them explicitly. Otherwise a finding fails when its severity is
    at or above the threshold. A severity outside the known scale fails too,
    so a gate never passes on a value it cannot rank. ``none`` never fails a
    threshold.
    """
    if not reports:
        return False
    if fail_on is None:
        return any(
            str(report.get("severity") or "").strip().lower() not in {"info", "none"}
            for report in reports
        )
    threshold = FAIL_ON_SEVERITIES.index(fail_on)
    for report in reports:
        severity = str(report.get("severity") or "").strip().lower()
        if severity == "none":
            continue
        if severity not in FAIL_ON_SEVERITIES:
            return True
        if FAIL_ON_SEVERITIES.index(severity) <= threshold:
            return True
    return False


def _print_error_panel(title: str, message: str) -> None:
    console = Console()
    error_text = Text()
    error_text.append(title, style="bold red")
    error_text.append("\n\n", style="white")
    error_text.append(message, style="white")
    panel = Panel(
        error_text,
        title=PANEL_TITLE,
        title_align="left",
        border_style="red",
        padding=(1, 2),
    )
    console.print("\n")
    console.print(panel)
    console.print()


def _print_model_connection_error(exc: BaseException) -> None:
    console = Console()
    error_text = Text()
    sub_hint = _subscription_error_hint(exc)
    if sub_hint is not None:
        border_style = "yellow"
        error_text.append("MODEL NOT AVAILABLE ON SUBSCRIPTION", style="bold yellow")
        error_text.append("\n\n", style="white")
        error_text.append(f"{sub_hint}\n", style="white")
        error_text.append(f"\nDetails: {exc}", style="dim white")
    else:
        border_style = "red"
        error_text.append("LLM CONNECTION FAILED", style="bold red")
        error_text.append("\n\n", style="white")
        error_text.append("Could not establish connection to the language model.\n", style="white")
        error_text.append("Please check your configuration and try again.\n", style="white")
        error_text.append(f"\nError: {exc}", style="dim white")

    panel = Panel(
        error_text,
        title=PANEL_TITLE,
        title_align="left",
        border_style=border_style,
        padding=(1, 2),
    )
    console.print("\n")
    console.print(panel)
    console.print()


def _print_cli_error(message: str) -> None:
    Console(stderr=True, soft_wrap=True).print(
        f"{command()}: error: {message}", markup=False, highlight=False
    )


HEADLESS_HINT = "If amberowl runs without a terminal (CI, nohup, pipes), pass -n to run headless."


def _fall_back_to_headless(args: argparse.Namespace) -> None:
    """Run headless when there is no terminal for the TUI to attach to.

    CI jobs, ``nohup``, pipes and cron have no tty; the Go TUI exits as soon
    as it tries to take over the screen. With a target the scan can still run
    as if ``-n`` was given. Without one the start screen is the only way to
    enter a target, so stop with the fix instead. A bare ``--resume`` is left
    to the picker, which already explains itself without a terminal.
    """
    if args.non_interactive or args.resume_picker or terminal_attached():
        return
    if args.needs_setup:
        report_error("no_terminal_for_setup")
        _print_error_panel(
            "NO TERMINAL ATTACHED",
            "The interactive interface needs a terminal and no target was given.\n"
            "Pass -t <target> -n to run headless.",
        )
        sys.exit(1)
    args.non_interactive = True
    Console().print("No terminal attached, running headless (same as -n).", style="dim")


def _reserve_gui_port(args: argparse.Namespace, port: int) -> socket.socket:
    """Check what only the web GUI needs, before Docker or a model is touched."""
    from strix.interface.web.server import bind_loopback

    if args.non_interactive:
        _print_cli_error("gui cannot be combined with -n/--non-interactive")
        sys.exit(2)
    try:
        return bind_loopback(port)
    except OSError as exc:
        _print_cli_error(f"cannot listen on 127.0.0.1:{port}: {exc}")
        sys.exit(1)


def _can_open_browser(listener: socket.socket) -> bool:
    from strix.interface.doctor import prepare_browser

    return prepare_browser(listener.getsockname()[1], may_ask=terminal_attached())


def _open_app(listener: socket.socket) -> "AppWindow":
    from strix.interface.app_window import AppWindow

    window = AppWindow(listener.getsockname()[1], secrets.token_urlsafe(32))
    window.open()
    return window


def _require_app() -> None:
    from strix.interface.app_window import app_problem, explain_problem

    problem, fix = app_problem()
    if problem:
        _print_cli_error(explain_problem(problem, fix))
        sys.exit(1)


def _pick_run_to_resume(args: argparse.Namespace) -> None:
    """A bare --resume: let the user pick a run, then load it like --resume <name>."""
    from strix.interface.resume_picker import PickerUnavailableError, pick_run
    from strix.report.runs import list_run_summaries

    try:
        chosen = pick_run(list_run_summaries(), runs_dir=RUNS_DIR_NAME)
    except PickerUnavailableError as exc:
        _print_cli_error(resume_run_list_message(f"{exc}."))
        sys.exit(2)
    if chosen is None:
        Console().print("No run selected.", style="dim")
        sys.exit(0)
    args.resume = chosen.run_name
    try:
        load_resume_state(args)
    except ResumeError as exc:
        _print_cli_error(str(exc))
        sys.exit(2)


def _bootstrap_scan(args: argparse.Namespace) -> None:
    """Warm up the model and prepare the run before the interface starts.

    Start-screen launches skip this: they verify the model and prepare the
    run once the user has entered a target.
    """
    set_scan_phase("preflight")
    try:
        asyncio.run(warm_up_llm())
    except ModelConnectionError as exc:
        report_error("model_connection_failed", exc)
        _print_model_connection_error(exc)
        sys.exit(1)
    persist_current()
    try:
        prepare_run(args)
    except ValueError as e:
        report_error("scan_preparation_failed", e)
        _print_error_panel("SCAN PREPARATION FAILED", str(e))
        sys.exit(1)
    telemetry_start(args)


def _force_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        with contextlib.suppress(ValueError, OSError):
            reconfigure(encoding="utf-8")


def main() -> None:
    if sys.platform == "win32":
        _force_utf8_streams()
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    setup_console_logging()

    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        try:
            parse_arguments()
        except SystemExit as exc:
            Console().print(
                _ROOT_SUBCOMMAND_HELP.replace("{command}", command()).strip(), markup=False
            )
            raise SystemExit(exc.code) from None

    # `strix view [<run>]` is a viewer-only subcommand, dispatched before the
    # scan argument parser (which requires a target) and before any scan setup.
    if len(sys.argv) > 1 and sys.argv[1] == "view":
        from strix.interface.viewer.cli import run_view

        run_view(sys.argv[2:])
        return

    # `strix report [RUN] --format html|pdf` exports a finished run's report.
    if len(sys.argv) > 1 and sys.argv[1] == "report":
        from strix.interface.report_cli import run_report

        sys.exit(run_report(sys.argv[2:]))

    # `strix doctor` checks this computer and exits.
    if len(sys.argv) > 1 and sys.argv[1] == "doctor":
        from strix.interface.doctor import run_doctor

        sys.exit(run_doctor(sys.argv[2:]))

    # `strix auth …` manages model-subscription sign-in and exits; it needs no
    # target, Docker, or scan setup.
    if len(sys.argv) > 1 and sys.argv[1] == "auth":
        from strix.interface.auth_cli import run_auth

        sys.exit(run_auth(sys.argv[2:]))

    # Generate native shell completion scripts before scan argument parsing.
    if len(sys.argv) > 1 and sys.argv[1] in ("completion", "completions"):
        from strix.interface.completions import run_completions

        sys.exit(run_completions(sys.argv[2:]))

    # The web GUI tries model connections in a process of its own. The packaged
    # binary has no python to run a module with, so it calls itself.
    if sys.argv[1:3] == ["gui", "--check-model"]:
        from strix.interface.web.model_check import main as check_model

        sys.exit(check_model(sys.argv[3:]))

    # `strix gui [-t …] [scan flags]` is a normal scan shown in the browser. sys.argv
    # stays as typed, because an update restarts the binary with it.
    gui = None
    if len(sys.argv) > 1 and sys.argv[1] == "gui":
        from strix.interface.web.cli import parse_gui_options

        gui = parse_gui_options(sys.argv[2:])

    # `strix app` is the same scan in a native window.
    if len(sys.argv) > 1 and sys.argv[1] == "app":
        from strix.interface.web.cli import parse_gui_options

        gui = parse_gui_options(sys.argv[2:], window=True)
        _require_app()

    # A closed scan is followed by a process of its own, which starts here.
    worker = None
    if gui is not None and "--worker" in sys.argv[2:3]:
        from strix.interface.web.next_scan import Worker

        worker = Worker()
        gui.scan_argv.remove("--worker")

    start_import_warmup()

    args = parse_arguments() if gui is None else parse_arguments(gui.scan_argv)
    gui_listener = None
    open_browser = False
    if gui is None:
        _fall_back_to_headless(args)
    elif worker is not None:
        gui_listener = worker.start.listener
        open_browser = worker.start.opens_browser
        vars(args).update(worker.start.options)
    else:
        gui_listener = _reserve_gui_port(args, gui.port)
        open_browser = gui.open_browser and _can_open_browser(gui_listener)
    if note := instruction_size_note(getattr(args, "instruction", None)):
        Console(stderr=True, soft_wrap=True).print(
            f"{command()}: note: {note}", markup=False, highlight=False
        )

    if worker is None:
        start_background_check()
    if worker is None and not args.non_interactive and prompt_update_if_available(Console()):
        if is_binary_install() and sys.platform != "win32":
            restart_after_update()
        sys.exit(0)

    if args.resume_picker:
        _pick_run_to_resume(args)

    check_docker_installed()
    pull_docker_image()
    # The start page of the web GUI asks for the model.
    validate_environment(needs_model=gui is None or not args.needs_setup)

    # Everything below imports the scan engine; do not race the warm-up thread.
    wait_for_import_warmup()

    # The model setup copies keys into the environment, which must not reach a next scan.
    environment = dict(os.environ)
    if args.non_interactive or not args.needs_setup:
        _bootstrap_scan(args)

    from strix.report.state import get_global_report_state

    exit_reason = "user_exit"
    following = None
    window = None
    try:
        if args.non_interactive:
            from strix.interface.cli import run_cli

            asyncio.run(run_cli(args))
            # Headless runs have no user to quit: the agent either finished
            # (already beaconed as finished_by_tool) or stopped on its own.
            exit_reason = "agent_stopped"
        elif gui is not None and gui_listener is not None:
            from strix.interface.web.runtime import run_web_gui

            if gui.window:
                window = _open_app(gui_listener)
            following = asyncio.run(
                run_web_gui(
                    args,
                    gui_listener,
                    open_browser=open_browser,
                    worker=worker,
                    environment=environment,
                    window=window,
                )
            )
            if following is not None and following.failed:
                exit_reason = "error"
        else:
            asyncio.run(run_tui(args))
    except InteractiveSetupUnavailableError as exc:
        exit_reason = "error"
        report_error("interactive_setup_unavailable", exc)
        _print_error_panel("INTERACTIVE SETUP UNAVAILABLE", str(exc))
        sys.exit(1)
    except InteractiveInterfaceExitedError as exc:
        exit_reason = "error"
        report_error("interactive_interface_exited", exc)
        _print_error_panel("INTERACTIVE INTERFACE STOPPED", f"{exc}.\n{HEADLESS_HINT}")
        sys.exit(1)
    except KeyboardInterrupt:
        exit_reason = "interrupted"
    except Exception as exc:
        exit_reason = "error"
        report_error("unhandled_exception", exc)
        raise
    finally:
        if window is not None and following is None:
            window.close()
        report_state = get_global_report_state()
        if report_state:
            status = {"interrupted": "interrupted", "error": "failed"}.get(
                exit_reason,
                "stopped",
            )
            report_state.cleanup(status=status)
            # Best-effort beacons on the way out. They reach the network, so a
            # second Ctrl-C lands here; abandon them rather than trading a clean
            # exit for a traceback.
            with contextlib.suppress(KeyboardInterrupt, Exception):
                posthog.end(report_state, exit_reason=exit_reason)
                scarf.end(report_state, exit_reason=exit_reason)

    if not args.run_name:
        # Setup mode where the user quit before starting a scan: nothing ran.
        notify_update(Console())
        return

    results_path = run_dir_for(args.run_name)

    display_completion_message(args, results_path)

    if following is not None:
        from strix.core.run_lock import release_runs
        from strix.interface.web.next_scan import serve_next_scans

        # This process stays, and one of the next may continue the scan.
        release_runs()
        if worker is not None:
            worker.finish(following)
        try:
            code = serve_next_scans(following, window)
        finally:
            if window is not None:
                window.close()
        sys.exit(code)

    if args.non_interactive:
        report_state = get_global_report_state()
        if report_state and findings_fail_build(report_state.vulnerability_reports, args.fail_on):
            sys.exit(2)


if __name__ == "__main__":
    main()
