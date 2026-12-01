"""Startup environment validation and Docker image management."""

import logging
import shutil
import sys
from typing import NoReturn

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from strix.config import IntegrationSettings, Settings, claude_code, codex, load_settings
from strix.credentials.config import OnePasswordConfigError, validate_onepassword_settings
from strix.interface.utils import (
    check_docker_connection,
    image_exists,
    process_pull_line,
)
from strix.telemetry import report_error


logger = logging.getLogger(__name__)


def _missing_web_search_vars(integrations: IntegrationSettings) -> list[str]:
    """Mirror the web_search provider rules: which key(s) the selected provider needs."""
    if integrations.web_search_provider == "exa":
        return [] if integrations.exa_api_key else ["EXA_API_KEY"]
    if integrations.web_search_provider == "perplexity":
        return [] if integrations.perplexity_api_key else ["PERPLEXITY_API_KEY"]
    if integrations.exa_api_key or integrations.perplexity_api_key:
        return []
    return ["EXA_API_KEY", "PERPLEXITY_API_KEY"]


# Provider knobs a claude-code/ run cannot honour (design §10 row 8).
_CLAUDE_CODE_IGNORED_SETTINGS = (
    ("api_key", "LLM_API_KEY"),
    ("api_base", "LLM_API_BASE"),
    ("extra_headers", "LLM_EXTRA_HEADERS"),
    ("extra_body", "LLM_EXTRA_BODY"),
    ("api_type", "STRIX_API_TYPE"),
    ("force_required_tool_choice", "STRIX_FORCE_REQUIRED_TOOL_CHOICE"),
)


def _claude_code_fail(console: Console, message: str, error_code: str) -> NoReturn:
    console.print(f"[red]{message}[/]")
    report_error(error_code)
    sys.exit(1)


def _validate_claude_code(settings: Settings, console: Console) -> None:
    """``STRIX_LLM=claude-code/…``: the CLI must exist, be new enough and be logged in."""
    model = settings.llm.model
    try:
        binary = claude_code.resolve_binary(settings.claude_code)
        version = claude_code.cli_version(binary)
        claude_code.check_cli_version(version)
        status = claude_code.auth_status(binary, claude_code.worker_env(settings))
    except claude_code.ClaudeCodeConfigError as exc:
        _claude_code_fail(console, f"STRIX_LLM={model}: {exc}", "claude_code_cli_unavailable")
    if not status.logged_in:
        profile = settings.claude_code.config_dir
        login = (
            f"CLAUDE_CONFIG_DIR={profile} {binary} auth login" if profile else "claude auth login"
        )
        console.print(
            f"[red]STRIX_LLM={model} uses your Claude Code login, but you're not "
            f"signed in.[/] Run [cyan]{login}[/] first."
        )
        report_error("claude_code_not_signed_in")
        sys.exit(1)
    if not status.first_party:
        console.print(
            f"[yellow]Claude Code is using API provider {status.api_provider!r}; only the "
            "first-party Claude login is tested with Strix.[/]"
        )
    ignored = [
        env_name
        for field, env_name in _CLAUDE_CODE_IGNORED_SETTINGS
        if getattr(settings.llm, field, None)
    ]
    if ignored:
        console.print(
            f"[yellow]Ignored with STRIX_LLM={model}: {', '.join(ignored)} "
            "(Claude Code uses its own login and request settings).[/]"
        )
    logger.info(
        "Environment OK (Claude Code %s, auth=%s)",
        ".".join(str(part) for part in version),
        status.auth_method or "unknown",
    )


def validate_environment() -> None:
    logger.info("Validating environment")
    console = Console()
    missing_required_vars = []
    missing_optional_vars = []

    settings = load_settings()

    try:
        claude_code.validate_subagent_llm(
            settings.llm.model, getattr(settings.llm, "subagent_model", None)
        )
    except claude_code.ClaudeCodeConfigError as exc:
        _claude_code_fail(console, str(exc), "invalid_subagent_llm")

    try:
        validate_onepassword_settings(settings.onepassword)
    except OnePasswordConfigError as exc:
        console.print(f"[red]1Password integration is misconfigured:[/] {exc}")
        report_error("invalid_onepassword_config")
        sys.exit(1)

    if claude_code.is_claude_code(settings.llm.model):
        _validate_claude_code(settings, console)
        return

    if codex.subscription_model(settings.llm.model):
        if not codex.is_authenticated():
            console.print(
                f"[red]STRIX_LLM={settings.llm.model} uses your ChatGPT subscription, "
                "but you're not signed in.[/] Run [cyan]strix auth login chatgpt[/] first."
            )
            report_error("subscription_not_signed_in")
            sys.exit(1)
        logger.info("Environment OK (ChatGPT subscription)")
        return

    if not settings.llm.model:
        missing_required_vars.append("STRIX_LLM")

    if not settings.llm.api_key:
        missing_optional_vars.append("LLM_API_KEY")

    if not settings.llm.api_base:
        missing_optional_vars.append("LLM_API_BASE")

    missing_optional_vars.extend(_missing_web_search_vars(settings.integrations))

    if missing_required_vars:
        error_text = Text()
        error_text.append("MISSING REQUIRED ENVIRONMENT VARIABLES", style="bold red")
        error_text.append("\n\n", style="white")

        for var in missing_required_vars:
            error_text.append(f"• {var}", style="bold yellow")
            error_text.append(" is not set\n", style="white")

        if missing_optional_vars:
            error_text.append("\nOptional environment variables:\n", style="dim white")
            for var in missing_optional_vars:
                error_text.append(f"• {var}", style="dim yellow")
                error_text.append(" is not set\n", style="dim white")

        error_text.append("\nRequired environment variables:\n", style="white")
        for var in missing_required_vars:
            if var == "STRIX_LLM":
                error_text.append("• ", style="white")
                error_text.append("STRIX_LLM", style="bold cyan")
                error_text.append(
                    " - Model name to use (e.g., 'openrouter/z-ai/glm-5.3' or "
                    "'anthropic/claude-opus-4-7')\n",
                    style="white",
                )

        if missing_optional_vars:
            error_text.append("\nOptional environment variables:\n", style="white")
            for var in missing_optional_vars:
                if var == "LLM_API_BASE":
                    error_text.append("• ", style="white")
                    error_text.append("LLM_API_BASE", style="bold cyan")
                    error_text.append(
                        " - Custom API base URL if using local models (e.g., Ollama, LMStudio)\n",
                        style="white",
                    )
                elif var == "PERPLEXITY_API_KEY":
                    error_text.append("• ", style="white")
                    error_text.append("PERPLEXITY_API_KEY", style="bold cyan")
                    error_text.append(
                        " - API key for Perplexity AI web search (alternative to Exa)\n",
                        style="white",
                    )
                elif var == "EXA_API_KEY":
                    error_text.append("• ", style="white")
                    error_text.append("EXA_API_KEY", style="bold cyan")
                    error_text.append(
                        " - API key for Exa web search (enables real-time research)\n",
                        style="white",
                    )
                elif var == "STRIX_REASONING_EFFORT":
                    error_text.append("• ", style="white")
                    error_text.append("STRIX_REASONING_EFFORT", style="bold cyan")
                    error_text.append(
                        " - Reasoning effort level: none, minimal, low, medium, high, xhigh, "
                        "max (default: high)\n",
                        style="white",
                    )

        error_text.append("\nExample setup:\n", style="white")
        error_text.append("export STRIX_LLM='openrouter/z-ai/glm-5.3'\n", style="dim white")

        if missing_optional_vars:
            for var in missing_optional_vars:
                if var == "LLM_API_BASE":
                    error_text.append(
                        "export LLM_API_BASE='http://localhost:11434'  "
                        "# needed for local models only\n",
                        style="dim white",
                    )
                elif var == "PERPLEXITY_API_KEY":
                    error_text.append(
                        "export PERPLEXITY_API_KEY='your-perplexity-key-here'\n", style="dim white"
                    )
                elif var == "EXA_API_KEY":
                    error_text.append("export EXA_API_KEY='your-exa-key-here'\n", style="dim white")
                elif var == "STRIX_REASONING_EFFORT":
                    error_text.append(
                        "export STRIX_REASONING_EFFORT='high'\n",
                        style="dim white",
                    )

        panel = Panel(
            error_text,
            title="[bold white]STRIX",
            title_align="left",
            border_style="red",
            padding=(1, 2),
        )

        logger.debug("Missing required env vars: %s", missing_required_vars)
        console.print("\n")
        console.print(panel)
        console.print()
        report_error("missing_required_config")
        sys.exit(1)
    logger.info(
        "Environment OK (optional missing: %s)",
        missing_optional_vars or "none",
    )


def check_docker_installed() -> None:
    if shutil.which("docker") is None:
        logger.debug("Docker CLI not found in PATH")
        console = Console()
        error_text = Text()
        error_text.append("DOCKER NOT INSTALLED", style="bold red")
        error_text.append("\n\n", style="white")
        error_text.append("The 'docker' CLI was not found in your PATH.\n", style="white")
        error_text.append(
            "Please install Docker and ensure the 'docker' command is available.\n\n", style="white"
        )

        panel = Panel(
            error_text,
            title="[bold white]STRIX",
            title_align="left",
            border_style="red",
            padding=(1, 2),
        )
        console.print("\n", panel, "\n")
        report_error("docker_not_installed")
        sys.exit(1)
    logger.debug("Docker CLI present")


def pull_docker_image() -> None:
    from docker.errors import DockerException

    console = Console()
    client = check_docker_connection()

    image = load_settings().runtime.image

    if image_exists(client, image):
        logger.debug("Docker image already present locally: %s", image)
        return

    logger.info("Pulling docker image: %s", image)
    console.print()
    console.print(f"[dim]Pulling image[/] {image}")
    console.print("[dim yellow]This only happens on first run and may take a few minutes...[/]")
    console.print()

    with console.status("[bold cyan]Downloading image layers...", spinner="dots") as status:
        try:
            layers_info: dict[str, str] = {}
            last_update = ""

            for line in client.api.pull(image, stream=True, decode=True):
                last_update = process_pull_line(line, layers_info, status, last_update)

        except DockerException as e:
            logger.debug("Failed to pull docker image %s", image, exc_info=True)
            console.print()
            error_text = Text()
            error_text.append("FAILED TO PULL IMAGE", style="bold red")
            error_text.append("\n\n", style="white")
            error_text.append(f"Could not download: {image}\n", style="white")
            error_text.append(str(e), style="dim red")

            panel = Panel(
                error_text,
                title="[bold white]STRIX",
                title_align="left",
                border_style="red",
                padding=(1, 2),
            )
            console.print(panel, "\n")
            report_error("image_pull_failed", e)
            sys.exit(1)

    logger.info("Docker image %s ready", image)
    success_text = Text()
    success_text.append("Docker image ready", style="#22c55e")
    console.print(success_text)
    console.print()
