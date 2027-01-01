"""Command-line argument parsing for the ``strix`` scan entrypoint."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, TypeGuard, cast

from strix.config import apply_config_override
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.paths import RUNS_DIR_NAME, run_dir_for, runtime_state_dir
from strix.i18n import t
from strix.interface.mount_approvals import mount_entries, verify_mounts
from strix.interface.scan_setup import attach_workspace_mount, build_targets_info
from strix.interface.update_check import self_update
from strix.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    resolve_workspace_files,
    validate_config_file,
)
from strix.report.runs import list_run_summaries
from strix.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")

# Translate argparse's built-in strings (usage, options, error, help/version)
# through the i18n layer. argparse routes these through ``gettext.gettext``,
# so replacing ``argparse._`` with a ``t()``-backed lookup localizes them.
_ARGPARSE_MESSAGE_KEYS: dict[str, str] = {
    "usage: ": "cli.argparse_usage",
    "options": "cli.argparse_options",
    "show this help message and exit": "cli.argparse_help",
    "show program's version number and exit": "cli.argparse_version",
    "%(prog)s: error: %(message)s\n": "cli.argparse_error",
    "unrecognized arguments: %s": "cli.argparse_unrecognized",
    "the following arguments are required: %s": "cli.argparse_required",
    "invalid choice: %(value)r (choose from %(choices)s)": "cli.argparse_invalid_choice",
    "argument %(argument_name)s: %(message)s": "cli.argparse_argument_error",
    "expected one argument": "cli.argparse_expected_one",
    "expected at most one argument": "cli.argparse_expected_at_most",
    "expected at least one argument": "cli.argparse_expected_at_least",
    "unexpected option string: %s": "cli.argparse_unexpected_option",
    "ambiguous option: %(option)s could match %(matches)s": "cli.argparse_ambiguous_option",
}


def _translate_argparse(message: str) -> str:
    """Return the localized form of an argparse built-in string."""
    key = _ARGPARSE_MESSAGE_KEYS.get(message)
    if key is None:
        return message
    translated = t(key)
    return translated if translated != key else message


argparse._ = _translate_argparse  # type: ignore[attr-defined]


# A minimal parser used to resolve --language/--config BEFORE the full parser
# renders help or error text. Registering every short option from the full
# parser with matching arity (plus ``nargs="?"`` on value-taking options) lets
# argparse split valid short-flag clusters (e.g. ``-nl es`` -> ``-n -l es``),
# avoid misreading ``-rl es`` as ``-l``, and survive missing or ambiguous other
# flags (e.g. ``strix -l es --config`` or ``strix --max 10 -l es``) so the full
# parser reports the error in the resolved language.
_ABBREV_PARSER = argparse.ArgumentParser(add_help=False, allow_abbrev=True, exit_on_error=False)
_ABBREV_PARSER.add_argument("-h", action="store_true")
_ABBREV_PARSER.add_argument("-v", action="store_true")
_ABBREV_PARSER.add_argument("-n", action="store_true")
_ABBREV_PARSER.add_argument("-t", nargs="?", action="append")
_ABBREV_PARSER.add_argument("-m", nargs="?")
_ABBREV_PARSER.add_argument("-r", nargs="?")
_ABBREV_PARSER.add_argument("-l", "--language", nargs="?")
_ABBREV_PARSER.add_argument("--config", nargs="?")


def _pre_resolve_language() -> None:
    """Resolve language from --language/-l and --config before argparse runs.

    Argparse evaluates help text at parse time, so we must resolve the language
    BEFORE parse_args() is called. A minimal parser resolves the same option
    abbreviations and short-flag clusters the real parse accepts (e.g.
    ``--conf`` -> ``--config``, ``-nl es`` -> ``-n -l es``).
    Priority matches ``_detect_language``: --language > STRIX_LANGUAGE env >
    --config file > default config > system locale.
    """
    from strix.i18n import set_config_path, set_language

    # Reset prior CLI overrides before re-evaluating argv so repeated calls stay clean.
    set_language(None)
    set_config_path(None)

    raw_args = sys.argv[1:]
    # Options after ``--`` are positional arguments, never flags.
    pre_args = raw_args[: raw_args.index("--")] if "--" in raw_args else raw_args

    try:
        namespace, _ = _ABBREV_PARSER.parse_known_args(pre_args)
    except argparse.ArgumentError:
        return

    if namespace.language:
        set_language(namespace.language)
    if namespace.config:
        set_config_path(namespace.config)


def get_version() -> str:
    try:
        from importlib.metadata import version

        return version("strix-agent")
    except Exception:
        return "unknown"


def _positive_budget(value: str) -> float:
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(t("cli.invalid_float", value=value)) from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError(t("cli.finite_number"))
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(t("cli.invalid_int", value=value)) from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError(t("cli.positive_integer"))
    return parsed


def _root_subcommand_help() -> str:
    """The subcommands the root help lists below the scan options."""
    return (
        f"{t('cli.subcommands_header')}\n"
        f"  strix cloud ...          {t('cli.subcommand_cloud')}\n"
        f"  strix auth ...           {t('cli.subcommand_auth')}\n"
        f"  strix view [RUN]         {t('cli.subcommand_view')}\n"
        f"  strix completions SHELL  {t('cli.subcommand_completions')}"
    )


def parse_arguments() -> argparse.Namespace:
    # Pre-scan for --language before argparse runs so help text can be translated
    _pre_resolve_language()

    parser = argparse.ArgumentParser(
        description=t("cli.description"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="\n".join(
            (
                f"""
{t("cli.examples_header")}
  # {t("cli.example_web_app")}
  strix --target https://example.com

  # {t("cli.example_github")}
  strix --target https://github.com/user/repo
  strix --target git@github.com:user/repo.git

  # {t("cli.example_local_code")}
  strix --target ./my-project

  # {t("cli.example_api_spec")}
  strix --target ./openapi.yaml --target https://api.example.com
  strix --target ./collection.postman_collection.json

  # {t("cli.example_postman")}
  strix --target postman://<collection-uuid> --target https://api.example.com
  strix --target "postman://<collection-uuid>?env=<environment-uuid>"

  # {t("cli.example_domain")}
  strix --target example.com

  # {t("cli.example_ip")}
  strix --target 192.168.1.42

  # {t("cli.example_multiple")}
  strix --target https://github.com/user/repo --target https://example.com
  strix --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # {t("cli.example_file")}
  strix --target-list ./targets.txt

  # {t("cli.example_instruction_inline")}
  strix --target example.com --instruction "Focus on authentication vulnerabilities"

  # {t("cli.example_instruction_file")}
  strix --target example.com --instruction-file ./instructions.txt
  strix --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # {t("cli.example_workspace")}
  strix --target ./my-project --workspace-file ./wordlist.txt
  strix --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml

Strix Cloud:
  strix cloud login
  strix cloud scans start --source . --yes --wait
  strix cloud                      # {t("cli.example_cloud_list")}

  {t("cli.example_cloud_run"):<32} https://app.strix.ai
  {t("cli.example_cloud_enterprise"):<32} https://strix.ai/demo
        """,
                _root_subcommand_help(),
            )
        ),
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"strix {get_version()}",
    )

    parser.add_argument(
        "--update",
        action="store_true",
        help=t("cli.update_help"),
    )

    parser.add_argument(
        "-l",
        "--language",
        type=str,
        default=None,
        help=t("cli.language_help"),
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help=t("cli.target_help"),
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help=t("cli.target_list_help"),
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help=t("cli.instruction_help"),
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help=t("cli.instruction_file_help"),
    )

    parser.add_argument(
        "--skills",
        type=str,
        metavar="NAMES",
        help="Comma-separated skills to load into the root agent before the scan starts "
        "(for example '--skills idor,mass_assignment,custom/my_method'). Use the bare name "
        "or '<category>/<name>'. Unknown names stop the run and list the available skills.",
    )

    parser.add_argument(
        "--skills-dir",
        dest="skills_dir",
        action="append",
        metavar="PATH",
        help="Directory with extra skills, in the same '<category>/<name>.md' layout as the "
        "built-in set. Repeat the option for more directories. A skill with the same path as "
        f"a built-in skill replaces it. Also read from the {SKILLS_DIR_ENV} environment variable.",
    )

    parser.add_argument(
        "--workspace-file",
        type=str,
        action="append",
        metavar="PATH[:DEST]",
        help=t("cli.workspace_file_help"),
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=t("cli.non_interactive_help"),
    )

    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=t("cli.fail_on_help"),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=t("cli.scan_mode_help"),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=t("cli.scope_mode_help"),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=t("cli.diff_base_help"),
    )

    parser.add_argument(
        "--config",
        type=str,
        help=t("cli.config_help"),
    )

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help=t("cli.mcp_config_help"),
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help=t("cli.mcp_server_help"),
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help=t("cli.mcp_exclude_help"),
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=t("cli.max_budget_help"),
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=t("cli.max_turns_help"),
    )

    parser.add_argument(
        "-r",
        "--resume",
        type=str,
        nargs="?",
        const="",
        metavar="RUN_NAME",
        help=t("cli.resume_help"),
    )

    args = parser.parse_args()
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.resume_picker = False
    args.targets_info = []
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None

    from strix.i18n import set_config_path, set_language

    if args.language:
        set_language(args.language)

    if args.config:
        # apply_config_override takes the validated config file Path; language
        # resolution gets a Path built straight from the flag, never the
        # validated data itself.
        config_path = validate_config_file(args.config)
        apply_config_override(config_path)
        set_config_path(Path(args.config).expanduser())

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(t("cli.error_mcp_config_not_found", path=args.mcp_config))
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["STRIX_MCP_CONFIG"] = str(mcp_config_path)

    # The skill registry reads this env var on every lookup, so writing the flag
    # into it (ahead of any entries the user already set) is enough to register.
    if args.skills_dir:
        skill_dirs: list[str] = []
        for raw in args.skills_dir:
            skills_dir = Path(raw).expanduser()
            if not skills_dir.is_dir():
                parser.error(f"--skills-dir directory not found: {raw}")
            skill_dirs.append(str(skills_dir))
        skill_dirs.extend(str(d) for d in env_skill_dirs() if str(d) not in skill_dirs)
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(skill_dirs)

    args.skills = parse_skill_names(args.skills)
    if args.skills and (skills_error := validate_requested_skills(args.skills, max_skills=None)):
        parser.error(f"--skills: {skills_error}")

    # The MCP loader reads these as its per-run include/exclude selection.
    if args.mcp_server:
        os.environ["STRIX_MCP_ONLY"] = ",".join(args.mcp_server)
    if args.mcp_exclude:
        os.environ["STRIX_MCP_EXCLUDE"] = ",".join(args.mcp_exclude)

    if args.update:
        sys.exit(0 if self_update() else 1)

    if args.fail_on and not args.non_interactive and terminal_attached():
        # Without a terminal main() switches to headless anyway, so the
        # flag is only out of place when the TUI would actually open.
        parser.error(t("cli.error_fail_on_headless_only"))

    if args.instruction and args.instruction_file:
        parser.error(t("cli.error_instruction_conflict"))

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(t("cli.error_empty_instruction_file", path=instruction_path))
        except Exception as e:
            parser.error(t("cli.error_read_instruction_file", path=instruction_path, error=e))

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    args.user_explicit_instruction = args.instruction if args.resume is not None else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume is not None:
        if args.target or args.target_list:
            parser.error(t("cli.error_resume_with_target"))
        if not args.resume.strip():
            # A bare --resume: main() opens the inline picker of prior runs
            # before anything launches; headless has nobody to pick, so it
            # lists them.
            args.resume = None
            args.resume_picker = True
            if args.non_interactive:
                parser.error(resume_run_list_message(t("cli.error_resume_headless_needs_name")))
            if not list_run_summaries():
                parser.error(t("cli.error_resume_no_runs", dir=RUNS_DIR_NAME))
            return args
        try:
            load_resume_state(args)
        except ResumeError as exc:
            parser.error(str(exc))
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(t("cli.error_no_target_headless"))
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            return args

        try:
            build_targets_info(args)
        except ValueError as e:
            parser.error(str(e))

    return args


def terminal_attached() -> bool:
    """Whether the TUI can take over the terminal: a tty on both ends, not dumb."""
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    return all(hasattr(stream, "isatty") and stream.isatty() for stream in (sys.stdin, sys.stdout))


class ResumeError(ValueError):
    """A prior run cannot be resumed as recorded; the message names why."""


def resume_run_list_message(lead: str) -> str:
    """``lead`` followed by the runs that ``--resume <name>`` would accept."""
    runs = list_run_summaries()
    if not runs:
        return t("cli.resume_no_runs_available", lead=lead, dir=RUNS_DIR_NAME)
    name_width = max(len(run.run_name) for run in runs)
    status_width = max(len(run.status) for run in runs)
    lines = [t("cli.resume_runs_in_dir", lead=lead, dir=RUNS_DIR_NAME)]
    lines.extend(
        f"  {run.run_name:<{name_width}}  {run.status:<{status_width}}  "
        f"{run.started_at[:19]:<19}  {run.target}".rstrip()
        for run in runs
    )
    return "\n".join(lines)


def parse_skill_names(raw: str | None) -> list[str]:
    """Split a comma-separated ``--skills`` value, dropping blanks and repeats."""
    names: list[str] = []
    for part in (raw or "").split(","):
        name = part.strip()
        if name and name not in names:
            names.append(name)
    return names


def _is_record(value: object) -> TypeGuard[dict[str, Any]]:
    return isinstance(value, dict)


def load_resume_state(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json.

    Raises :class:`ResumeError` when the run is missing, unreadable, or its
    recorded workspace is gone.
    """
    from strix.report.writer import read_run_record

    if Path(args.resume).name != args.resume or args.resume in {".", ".."}:
        raise ResumeError("--resume needs a run name, not a path.")
    run_dir = run_dir_for(args.resume)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        raise ResumeError(t("cli.error_resume_missing_run", name=args.resume, path=state_path))
    try:
        state = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        raise ResumeError(t("cli.error_resume_unreadable", name=args.resume, error=exc)) from exc

    targets: list[Any] = state.get("targets_info") or []
    args.targets_info = targets
    # A target-less run has no targets_info at all. It is driven by its
    # instruction, over a mounted working directory or over nothing when the
    # mount was declined, so either of those is enough to resume it.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount and not state.get("user_instruction"):
        raise ResumeError(t("cli.error_resume_no_targets", name=args.resume))

    for target in args.targets_info:
        if not _is_record(target) or not isinstance(target.get("type"), str):
            raise ResumeError(f"--resume {args.resume}: invalid target in run.json")
        details = target.setdefault("details", {})
        if not _is_record(details):
            raise ResumeError(f"--resume {args.resume}: invalid target details in run.json")
        kind = target.get("type")
        if kind not in ("local_code", "repository"):
            continue
        key = "target_path" if kind == "local_code" else "cloned_repo_path"
        path = details.get(key)
        subdir = details.get("workspace_subdir")
        if not isinstance(path, str) or not path or not isinstance(subdir, str) or not subdir:
            raise ResumeError(f"--resume {args.resume}: invalid local source in run.json")
        if subdir in {".", ".."} or "/" in subdir or "\\" in subdir:
            raise ResumeError(f"--resume {args.resume}: invalid workspace directory")
        try:
            resolved = Path(path).expanduser().resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise ResumeError(f"--resume {args.resume}: invalid local path: {exc}") from exc
        if kind == "repository" and not resolved.is_dir():
            raise ResumeError(t("cli.error_resume_missing_repo", name=args.resume, path=path))
        if kind == "local_code":
            try:
                check_mountable_dir(resolved)
            except ValueError as exc:
                raise ResumeError(f"--resume {args.resume}: {exc}") from exc
        details[key] = str(resolved)

    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not args.skills:
        stored_skills = cast("list[str]", state.get("skills") or [])
        args.skills = [str(name) for name in stored_skills if str(name).strip()]
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it.
    args.workspace_mount = workspace_mount

    # Replace the workspace files the run started with, unless this resume names
    # its own. The persisted record is revalidated like a fresh flag, so an
    # edited run.json cannot widen what a resume places. A file deleted between
    # runs is dropped rather than fatal: it is context for the agent, not scope.
    restore_files = not getattr(args, "workspace_files", None)
    stored_files: list[Any] = state.get("workspace_files") or []
    if restore_files:
        restored = [
            f"{source_path}:{workspace_path}"
            for workspace_file in stored_files
            if _is_record(workspace_file)
            and (source_path := Path(str(workspace_file.get("source_path") or ""))).is_file()
            and (workspace_path := str(workspace_file.get("workspace_path") or ""))
        ]
        try:
            args.workspace_files = resolve_workspace_files(restored)
        except ValueError as error:
            raise ResumeError(
                t("cli.error_resume_invalid_workspace_file", name=args.resume, error=error)
            ) from error
    if workspace_mount:
        if not isinstance(workspace_mount, str):
            raise ResumeError(f"--resume {args.resume}: invalid working directory")
        mount_path = Path(workspace_mount).expanduser()
        if not mount_path.is_dir():
            raise ResumeError(
                t("cli.error_resume_missing_workdir", name=args.resume, path=workspace_mount)
            )
        # A run only ever mounts the directory it was started in, which is
        # also where its record lives, so anything else is not what was confirmed.
        if mount_path.resolve() != Path.cwd().resolve():
            raise ResumeError(
                f"--resume {args.resume}: refusing to mount {workspace_mount} — "
                f"it is not the directory this run was started in. The run record "
                f"may have been tampered with; start a fresh run."
            )
        args.workspace_mount = str(Path.cwd())
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
    agents_path = runtime_state_dir(run_dir) / "agents.json"
    if not agents_path.exists():
        raise ResumeError(t("cli.error_resume_missing_agents", name=args.resume, path=agents_path))
    try:
        restored_files = args.workspace_files if restore_files else []
        verify_mounts(
            run_dir,
            mount_entries(args.local_sources, restored_files),
            interactive=not getattr(args, "non_interactive", False) and terminal_attached(),
            pending_files=len(restored_files) < len(stored_files),
        )
    except (TypeError, ValueError) as exc:
        raise ResumeError(f"--resume {args.resume}: {exc}") from exc
