# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Command-line argument parsing for the ``strix`` scan entrypoint."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, cast

from strix.amberowl_version import display_version
from strix.config import apply_config_override
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.auth_profiles import load_auth_profiles, register_auth_profiles
from strix.core.checks import CHECK_PLANS, DEFAULT_CHECK_PLAN
from strix.core.checks import levels as check_levels
from strix.core.paths import RUNS_DIR_NAME, run_dir_for, runtime_state_dir
from strix.core.report_language import REPORT_LANGUAGE_ENV, normalize_report_language
from strix.core.retest import load_retest_source
from strix.core.scope_policy import parse_rules
from strix.core.secrets_vault import get_vault, register_secret_specs
from strix.core.traffic import MAX_RATE_LIMIT, MIN_RATE_LIMIT
from strix.interface.branding import APP_NAME, command
from strix.interface.fork_update import self_update
from strix.interface.scan_setup import (
    HOST_GATEWAY_HOSTNAME,
    attach_workspace_mount,
    build_targets_info,
)
from strix.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    resolve_workspace_files,
    rewrite_localhost_auth_profiles,
    validate_config_file,
)
from strix.report.cvss_rating import CVSS_VERSION_ENV, CVSS_VERSIONS, normalize_cvss_version
from strix.report.runs import list_run_summaries
from strix.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")
_LEVEL_CHOICES = ", ".join(
    f"{name}={'|'.join(values)}" for name, values in check_levels.CHOICES.items()
)


def get_version() -> str:
    try:
        from strix.amberowl_version import installed_version

        return installed_version()
    except Exception:
        return "unknown"


def _positive_budget(value: str) -> float:
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


# About 3k tokens. Every agent reads the instructions in its system prompt, so the
# cost grows with the number of agents, and much more on models without a prompt cache.
INSTRUCTION_NOTE_CHARS = 12_000


def _check_levels(args: argparse.Namespace) -> dict[str, str]:
    """What the options change in the preset of the depth. Raises ValueError."""
    changes = check_levels.parse(args.check_level or [])
    of_checks = check_levels.of_checks(changes)
    if changes and args.resume is not None:
        raise ValueError("--check-level does not go with --resume, which keeps those of the run")
    if args.all_ports and of_checks.get("ports", "all") != "all":
        raise ValueError(f"--all-ports contradicts --check-level ports={of_checks['ports']}")
    if args.check_plan == "classic" and (args.all_ports or of_checks):
        raise ValueError(
            "--all-ports and --check-level need the fixed checks (--checks new). "
            "Only the level 'topics' works without them"
        )
    if args.retest and of_checks.items() - {("ports", "all")}:
        raise ValueError(
            "a --retest runs the checks as the earlier scan did. --check-level can only "
            "set ports=all and topics"
        )
    changes, consent = check_levels.without_consent(changes)
    args.all_ports = args.all_ports or consent
    return changes


def instruction_size_note(instruction: str | None) -> str | None:
    """A note for the user when the instructions are long enough to cost noticeably."""
    size = len(instruction or "")
    if size <= INSTRUCTION_NOTE_CHARS:
        return None
    return (
        f"the instructions are {size:,} characters (about {size // 4:,} tokens). Every agent "
        "reads them in its system prompt, so they are paid for once per agent, and on every "
        "turn with models that do not cache prompts. One or two pages are usually enough: "
        "see docs/usage/instructions.mdx."
    )


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=command(),
        description="amberowl: penetration tests by a team of AI agents",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        # %(prog)s is the command it was installed as. Write a literal percent sign as %%.
        epilog="""
Examples:
  # Web application penetration test
  %(prog)s --target https://example.com

  # GitHub repository analysis
  %(prog)s --target https://github.com/user/repo
  %(prog)s --target git@github.com:user/repo.git

  # Local code analysis
  %(prog)s --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  %(prog)s --target ./openapi.yaml --target https://api.example.com
  %(prog)s --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  %(prog)s --target postman://<collection-uuid> --target https://api.example.com
  %(prog)s --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  %(prog)s --target example.com

  # IP address penetration test
  %(prog)s --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  %(prog)s --target https://github.com/user/repo --target https://example.com
  %(prog)s --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  %(prog)s --target-list ./targets.txt

  # Custom instructions (inline)
  %(prog)s --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  %(prog)s --target example.com --instruction-file ./instructions.txt
  %(prog)s --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  %(prog)s --target ./my-project --workspace-file ./wordlist.txt
  %(prog)s --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml
        """,
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"{APP_NAME} {display_version(get_version())}",
    )

    parser.add_argument(
        "--update",
        action="store_true",
        help="Update amberowl to the latest version on main and exit. "
        "A checkout on main is fast-forwarded with git pull --ff-only; pipx, uv "
        "and pip installs are reinstalled from the fork's repository.",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (e.g., 'Use the following credentials to access the app: "
        "admin:password123'), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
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
        help="Place a file from this machine into the sandbox workspace before the scan "
        "starts, for example a wordlist, an API specification, or notes. Repeat the option "
        "for more files. DEST is the path inside /workspace and defaults to the file name "
        "(for example '--workspace-file ./wordlist.txt:lists/wordlist.txt'). amberowl copies "
        "the file into the sandbox, outside every target directory. The agent can edit the "
        "copy. The file on this machine does not change.",
    )

    parser.add_argument(
        "--auth-profile",
        dest="auth_profile",
        action="append",
        metavar="PATH",
        help="YAML or JSON file with test accounts for authenticated scans: a single "
        "profile, a list, or a 'profiles' list. Each profile has a 'name' and optional "
        "'role', 'login_url', 'username', 'password' (or 'password_env'), 'totp_secret' "
        "(or 'totp_secret_env'), 'headers', 'cookies', and 'notes'. Repeat the option for "
        "more files. Give two or more roles to test authorization between them. Secrets "
        "never reach the model, the sandbox or run.json: agents see placeholders such as "
        "{{secret:<name>.password}} that are filled in right before a request or command "
        "is sent.",
    )

    parser.add_argument(
        "--secret",
        dest="secret",
        action="append",
        metavar="NAME=env:VAR",
        help="A credential agents may use but never see, read from an environment "
        "variable (NAME=env:VAR) or a file (NAME=file:PATH); repeat for more. Agents "
        "write {{secret:NAME}} and it is filled in right before a request or command is "
        "sent. Its value is masked in everything sent to the model, the reports, run.json "
        "and the logs, including the instruction text.",
    )

    parser.add_argument(
        "--rate-limit",
        type=float,
        metavar="RPS",
        help="Ceiling on requests per second against the targets, for fragile or "
        "production systems. Every agent is told the limit together with the matching "
        "flags for ffuf, nuclei, httpx, katana, sqlmap, and scripts. Agents also check "
        "target health (429, 503, WAF blocks) and back off on their own. Advisory: "
        "agents follow it, the proxy does not enforce it.",
    )

    parser.add_argument(
        "--hard-scope",
        action="store_true",
        help="Enforce scope instead of only describing it: the request tools refuse hosts "
        "outside the targets and --scope-allow, and stored or found secrets are only filled "
        "in for in-scope and passage hosts. Without it, scope is advisory as before.",
    )

    parser.add_argument(
        "--scope-allow",
        action="append",
        metavar="PATTERN",
        help="With --hard-scope: more hosts the scan may test, comma-separated or repeated. "
        "host (that host), *.example.com (subdomains), host:8443 (one port), 10.0.0.0/24.",
    )

    parser.add_argument(
        "--scope-passage",
        action="append",
        metavar="PATTERN",
        help="With --hard-scope: hosts the browser may visit to sign in but that are never "
        "tested, such as an SSO or identity provider the app redirects to. Same patterns as "
        "--scope-allow.",
    )

    parser.add_argument(
        "--report-language",
        metavar="LANG",
        help="Language for the report text the agents write: finding titles, descriptions, "
        "impact, remediation and the executive summary (for example German, de, fr, pt-BR). "
        "Code, payloads, requests, identifiers and severity values stay as they are. "
        f"Default: English, or ${REPORT_LANGUAGE_ENV}.",
    )

    parser.add_argument(
        "--cvss-version",
        choices=CVSS_VERSIONS,
        help="CVSS version that rates findings. The score and severity are computed from "
        "the vector the agent gives, with a reason for each metric. "
        f"Default: 4.0, or ${CVSS_VERSION_ENV}.",
    )

    parser.add_argument(
        "--checks",
        dest="check_plan",
        choices=CHECK_PLANS,
        help="'new' runs the fixed checks (security headers, cookies, CORS, TLS, exposed "
        "files, JavaScript libraries, open ports, a fixed set of nuclei templates) beside the "
        "agents in every scan of a web target, without model costs. 'classic' leaves them out, "
        "as before. "
        f"Default: {DEFAULT_CHECK_PLAN}.",
    )

    parser.add_argument(
        "--all-ports",
        action="store_true",
        help="Let the fixed checks ask for all 65535 TCP ports of each target host instead of "
        "the most common ones, at any depth. Takes longer and is easier to notice, so use it "
        "only where you may scan every port. Short for --check-level ports=all.",
    )

    parser.add_argument(
        "--check-level",
        dest="check_level",
        action="append",
        metavar="NAME=VALUE",
        help="Change one thing that --scan-mode decides for the checks, for example "
        f"paths=long. Can be repeated. {_LEVEL_CHOICES}. 'topics' are the standard topics "
        "the agents work off, the only one that costs model tokens. A scan limited to code "
        "changes runs neither the checks nor the topics.",
    )

    parser.add_argument(
        "--fresh-rules",
        action="store_true",
        help="Load the newest rules for the fixed checks (nuclei templates, JavaScript "
        "libraries) from GitHub before this scan, instead of using those of the sandbox "
        "image. Only templates approved by name are taken. Leave it out for scans you want "
        "to compare. Without a connection the rules of the image are used.",
    )

    parser.add_argument(
        "--retest",
        metavar="RUN",
        help="Re-test the findings of an earlier run instead of starting a new assessment. "
        "RUN is that run's directory (for example amberowl_runs/<run-name>) or its "
        "vulnerabilities.json. Agents verify each finding and record fixed, "
        "still_vulnerable, not_reproducible, or inconclusive; the verdicts are written to "
        "retest.json and the report. Without -t/--target the earlier run's targets are used.",
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=(
            "Run in non-interactive mode (no TUI, exits on completion). "
            "Default is interactive mode with TUI."
        ),
    )

    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=(
            "Headless mode only: exit 2 only when a finding is at or above this severity "
            "(critical, high, medium, low, info). Lower findings are still written to every "
            "report artifact. A finding with an unrecognized severity always counts. "
            "Default: any finding exits 2."
        ),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    parser.add_argument(
        "--config",
        type=str,
        help="Path to a custom config file (JSON) to use instead of ~/.strix/cli-config.json",
    )

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help="Path to an MCP servers JSON file to use instead of ~/.strix/mcp-servers.json.",
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help="Use only this MCP connection for the run, by its config name "
        "(repeatable). Every other configured connection is skipped.",
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help="Skip this MCP connection for the run, by its config name (repeatable).",
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=(
            "Maximum LLM cost in USD (> 0). The scan stops cleanly when this limit is reached. "
            "Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped "
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )

    parser.add_argument(
        "-r",
        "--resume",
        type=str,
        nargs="?",
        const="",
        metavar="RUN_NAME",
        help=(
            "Resume a prior scan by its run name (the dir under ./amberowl_runs/). "
            "Picks up the root + every non-terminal subagent's full LLM history "
            "and agent topology. Skips fresh run-name generation. Without a "
            "name, opens a picker of the prior runs."
        ),
    )

    args = parser.parse_args(argv)
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.resume_picker = False
    args.targets_info = []
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None

    # Absolute, because the web GUI can move on to another folder.
    if args.config:
        apply_config_override(validate_config_file(args.config).absolute())

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(f"--mcp-config file not found: {args.mcp_config}")
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["STRIX_MCP_CONFIG"] = str(mcp_config_path)
    if mcp_config := os.environ.get("STRIX_MCP_CONFIG"):
        os.environ["STRIX_MCP_CONFIG"] = str(Path(mcp_config).expanduser().absolute())

    # The skill registry reads this env var on every lookup, so writing the flag
    # into it (ahead of any entries the user already set) is enough to register.
    if args.skills_dir or env_skill_dirs():
        skill_dirs: list[str] = []
        for raw in args.skills_dir or []:
            skills_dir = Path(raw).expanduser()
            if not skills_dir.is_dir():
                parser.error(f"--skills-dir directory not found: {raw}")
            skill_dirs.append(str(skills_dir.absolute()))
        given = [str(d.absolute()) for d in env_skill_dirs()]
        skill_dirs.extend(d for d in given if d not in skill_dirs)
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

    try:
        args.check_levels = _check_levels(args)
    except ValueError as error:
        parser.error(str(error))

    if args.fail_on and not args.non_interactive and terminal_attached():
        # Without a terminal main() switches to headless anyway, so the
        # flag is only out of place when the TUI would actually open.
        parser.error("--fail-on only applies to headless runs; add -n/--non-interactive.")

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    args.auth_profile_paths = [
        str(Path(path).expanduser().resolve()) for path in getattr(args, "auth_profile", None) or []
    ]
    try:
        args.auth_profiles = load_auth_profiles(args.auth_profile_paths)
        register_auth_profiles(args.auth_profiles)
        args.auth_profiles = rewrite_localhost_auth_profiles(
            args.auth_profiles, HOST_GATEWAY_HOSTNAME
        )
    except ValueError as error:
        parser.error(f"--auth-profile: {error}")
    try:
        args.secret_specs = register_secret_specs(getattr(args, "secret", None) or [])
    except ValueError as error:
        parser.error(f"--secret: {error}")
    # A credential typed into the instruction is swapped for its placeholder, so
    # the agents can still use it without seeing it.
    if args.instruction:
        args.instruction = get_vault().mask(args.instruction)

    if (args.scope_allow or args.scope_passage) and not args.hard_scope and args.resume is None:
        parser.error("--scope-allow and --scope-passage need --hard-scope")
    try:
        parse_rules(args.scope_allow)
        parse_rules(args.scope_passage)
    except ValueError as error:
        parser.error(f"--scope-allow/--scope-passage: {error}")

    rate_limit = getattr(args, "rate_limit", None)
    if rate_limit is not None and not MIN_RATE_LIMIT <= rate_limit <= MAX_RATE_LIMIT:
        parser.error(f"--rate-limit must be between {MIN_RATE_LIMIT:g} and {MAX_RATE_LIMIT:g}")

    language_source = "--report-language"
    language = getattr(args, "report_language", None)
    if language is None and os.environ.get(REPORT_LANGUAGE_ENV):
        language_source, language = REPORT_LANGUAGE_ENV, os.environ[REPORT_LANGUAGE_ENV]
    try:
        args.report_language = normalize_report_language(language)
    except ValueError as error:
        parser.error(f"{language_source}: {error}")

    # Only a version the user chose; unset, a resume keeps the run's own and a
    # new scan rates with the default. The env var is a default for new scans:
    # a resume switches versions only on an explicit --cvss-version.
    env_version = None if args.resume is not None else os.environ.get(CVSS_VERSION_ENV)
    try:
        args.cvss_version = normalize_cvss_version(
            getattr(args, "cvss_version", None) or env_version
        )
    except ValueError as error:
        parser.error(f"{CVSS_VERSION_ENV}: {error}")

    args.retest_path = None
    args.retest_source = None
    if getattr(args, "retest", None):
        try:
            args.retest_source = load_retest_source(args.retest)
        except ValueError as error:
            parser.error(f"--retest: {error}")
        args.retest_path = args.retest_source.path
        if args.resume is None and not args.target and not args.target_list:
            if not args.retest_source.targets:
                parser.error(
                    "--retest: the earlier run records no targets; give them with -t/--target"
                )
            args.target = list(args.retest_source.targets)

    args.user_explicit_instruction = args.instruction if args.resume is not None else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume is not None:
        if args.target or args.target_list:
            parser.error(
                "Cannot combine --resume with --target/--target-list. "
                "--resume picks up where the prior run left off, including the "
                "original target list."
            )
        if not args.resume.strip():
            # A bare --resume: main() opens the inline picker of prior runs
            # before anything launches; headless has nobody to pick, so it
            # lists them.
            args.resume = None
            args.resume_picker = True
            if args.non_interactive:
                parser.error(resume_run_list_message("--resume needs a run name in headless mode."))
            if not list_run_summaries():
                parser.error(f"--resume: no runs in ./{RUNS_DIR_NAME} to resume")
            return args
        try:
            load_resume_state(args)
        except ResumeError as exc:
            parser.error(str(exc))
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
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
        return f"{lead} There are no runs in ./{RUNS_DIR_NAME}."
    name_width = max(len(run.run_name) for run in runs)
    status_width = max(len(run.status) for run in runs)
    lines = [f"{lead} Runs in ./{RUNS_DIR_NAME}:"]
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


def load_resume_state(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json.

    Raises :class:`ResumeError` when the run is missing, unreadable, or its
    recorded workspace is gone.
    """
    from strix.report.writer import read_run_record

    run_dir = run_dir_for(args.resume)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: no such run "
            f"(missing {state_path}; remove --resume for a fresh start)"
        )
    try:
        state = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        raise ResumeError(f"--resume {args.resume}: run.json unreadable: {exc}") from exc

    args.targets_info = state.get("targets_info") or []
    # A target-less run has no targets_info at all. It is driven by its
    # instruction, over a mounted working directory or over nothing when the
    # mount was declined, so either of those is enough to resume it.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount and not state.get("user_instruction"):
        raise ResumeError(f"--resume {args.resume}: run.json has no targets_info")

    for target in args.targets_info:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        if target.get("type") == "local_code" and details.get("target_path"):
            try:
                check_mountable_dir(Path(details["target_path"]).expanduser())
            except ValueError as exc:
                raise ResumeError(f"--resume {args.resume}: {exc}") from exc
            continue
        if target.get("type") != "repository":
            continue
        cloned = details.get("cloned_repo_path")
        if not cloned:
            continue
        if not Path(cloned).expanduser().exists():
            raise ResumeError(
                f"--resume {args.resume}: cloned repo at {cloned} is missing. "
                f"It was deleted between runs. Pick a fresh --run-name to "
                f"re-clone, or restore the directory before resuming."
            )

    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not args.skills:
        stored_skills = cast("list[str]", state.get("skills") or [])
        args.skills = [str(name) for name in stored_skills if str(name).strip()]
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount

    # Replace the workspace files the run started with, unless this resume names
    # its own. The persisted record is revalidated like a fresh flag, so an
    # edited run.json cannot widen what a resume places. A file deleted between
    # runs is dropped rather than fatal: it is context for the agent, not scope.
    if not getattr(args, "workspace_files", None):
        restored = [
            f"{source_path}:{workspace_path}"
            for workspace_file in state.get("workspace_files") or []
            if isinstance(workspace_file, dict)
            and (source_path := Path(str(workspace_file.get("source_path") or ""))).is_file()
            and (workspace_path := str(workspace_file.get("workspace_path") or ""))
        ]
        try:
            args.workspace_files = resolve_workspace_files(restored)
        except ValueError as error:
            raise ResumeError(f"--resume {args.resume}: invalid workspace file: {error}") from error

    # Reload the auth profiles the run started with, unless this resume names its
    # own. Only the paths are persisted; secrets and *_env values are read again.
    if not getattr(args, "auth_profile_paths", None):
        args.auth_profile_paths = [
            str(path) for path in state.get("auth_profile_paths") or [] if isinstance(path, str)
        ]
        try:
            args.auth_profiles = load_auth_profiles(args.auth_profile_paths)
            register_auth_profiles(args.auth_profiles)
            args.auth_profiles = rewrite_localhost_auth_profiles(
                args.auth_profiles, HOST_GATEWAY_HOSTNAME
            )
        except ValueError as error:
            raise ResumeError(f"--resume {args.resume}: invalid auth profile: {error}") from error
    if not getattr(args, "secret_specs", None):
        try:
            args.secret_specs = register_secret_specs(
                [
                    spec
                    for spec in cast("list[Any]", state.get("secret_specs") or [])
                    if isinstance(spec, str)
                ]
            )
        except ValueError as error:
            raise ResumeError(f"--resume {args.resume}: --secret: {error}") from error
    if args.instruction:
        args.instruction = get_vault().mask(args.instruction)
    # A hard scope stays hard on resume; this resume may add patterns.
    if state.get("hard_scope"):
        args.hard_scope = True
        for key in ("scope_allow", "scope_passage"):
            saved = [str(item) for item in cast("list[Any]", state.get(key) or [])]
            setattr(args, key, saved + list(getattr(args, key, None) or []))
    if getattr(args, "rate_limit", None) is None and isinstance(
        state.get("rate_limit"), int | float
    ):
        args.rate_limit = float(state["rate_limit"])
    # Keep the run's report language unless this resume names its own.
    if getattr(args, "report_language", None) is None:
        try:
            args.report_language = normalize_report_language(state.get("report_language"))
        except ValueError:
            args.report_language = None
    # Runs from before the fixed checks go on without them.
    if getattr(args, "check_plan", None) is None:
        saved_plan = state.get("check_plan")
        args.check_plan = saved_plan if saved_plan in CHECK_PLANS else "classic"
    if state.get("fresh_rules") is True:
        args.fresh_rules = True
    if state.get("all_ports") is True:
        args.all_ports = True
    try:
        args.check_levels = check_levels.checked(state.get("check_levels") or {})
    except ValueError as error:
        raise ResumeError(f"--resume {args.resume}: {error}") from error
    # Keep rating with the run's CVSS version: its findings already carry it. Runs
    # from before the choice existed rated with 3.1.
    if getattr(args, "cvss_version", None) is None:
        try:
            args.cvss_version = normalize_cvss_version(state.get("cvss_version")) or "3.1"
        except ValueError:
            args.cvss_version = "3.1"
    # Re-test the same findings the run started with, unless this resume names its own.
    if not getattr(args, "retest_source", None) and state.get("retest_path"):
        try:
            args.retest_source = load_retest_source(str(state["retest_path"]))
        except ValueError as error:
            raise ResumeError(
                f"--resume {args.resume}: invalid --retest source: {error}"
            ) from error
        args.retest_path = args.retest_source.path
    if workspace_mount:
        if not Path(workspace_mount).expanduser().is_dir():
            raise ResumeError(
                f"--resume {args.resume}: the working directory {workspace_mount} "
                f"is missing. Restore it before resuming, or start a fresh run."
            )
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
    agents_path = runtime_state_dir(run_dir) / "agents.json"
    if not agents_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: missing {agents_path}. The run was "
            f"persisted but never reached its first agent snapshot — "
            f"there's nothing to resume from. Pick a fresh --run-name "
            f"or remove --resume to start over with the same targets."
        )
