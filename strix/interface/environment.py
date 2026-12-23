# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Startup environment validation and Docker image management."""

import logging
import shutil
import sys
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from strix.config import IntegrationSettings, codex, load_settings
from strix.core.ablation import UnknownDisabledToolError, disabled_tools
from strix.interface.branding import PANEL_TITLE, command
from strix.interface.utils import (
    check_docker_connection,
    image_exists,
    process_pull_line,
)
from strix.runtime.sandbox_image import (
    DEFAULT_IMAGE,
    SandboxImageError,
    build_sandbox_image,
    find_former_image,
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


def validate_environment(*, needs_model: bool = True) -> None:
    logger.info("Validating environment")
    console = Console()
    missing_required_vars = []
    missing_optional_vars = []

    settings = load_settings()

    try:
        disabled_tools()
    except UnknownDisabledToolError as exc:
        console.print(f"[red]{exc}[/]")
        report_error("unknown_disabled_tool")
        sys.exit(1)

    if not needs_model:
        return

    if codex.subscription_model(settings.llm.model):
        if not codex.is_authenticated():
            console.print(
                f"[red]STRIX_LLM={settings.llm.model} uses your ChatGPT subscription, "
                f"but you're not signed in.[/] Run [cyan]{command()} auth login chatgpt[/] first."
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
            title=PANEL_TITLE,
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
            title=PANEL_TITLE,
            title_align="left",
            border_style="red",
            padding=(1, 2),
        )
        console.print("\n", panel, "\n")
        report_error("docker_not_installed")
        sys.exit(1)
    logger.debug("Docker CLI present")


def _tag_pinned_image(client: Any, image: str) -> None:
    """Give an image pinned as ``name:tag@digest`` its tag locally.

    Docker drops the tag when it pulls by digest and lists the image as ``<none>``.
    The tag is only for people reading ``docker images``: scans keep using the digest,
    so a failure is not worth stopping for, and a tag already in use is left alone.
    """
    from docker.errors import DockerException

    name, _, digest = image.partition("@")
    repository, _, tag = name.rpartition(":")
    if not digest or not repository or "/" in tag:
        return
    try:
        if not image_exists(client, name):
            client.images.get(image).tag(repository, tag=tag)
    except (DockerException, OSError):
        logger.warning("Could not tag the sandbox image as %s", name, exc_info=True)


def _exit_without_image(console: Console, title: str, message: str, detail: str) -> None:
    error_text = Text()
    error_text.append(title, style="bold red")
    error_text.append("\n\n", style="white")
    error_text.append(f"{message}\n", style="white")
    error_text.append(detail, style="dim red")
    panel = Panel(
        error_text, title=PANEL_TITLE, title_align="left", border_style="red", padding=(1, 2)
    )
    console.print()
    console.print(panel, "\n")
    sys.exit(1)


def _provide_default_image(console: Console, client: Any) -> None:
    """Name the image downloaded by an earlier version, or build it here."""
    former = find_former_image(client, DEFAULT_IMAGE)
    if former is not None:
        repository, _, tag = DEFAULT_IMAGE.rpartition(":")
        client.images.get(former).tag(repository, tag=tag)
        logger.info("Using %s as %s", former, DEFAULT_IMAGE)
        return
    console.print()
    console.print(f"[dim]Building image[/] {DEFAULT_IMAGE}")
    console.print(
        "[dim yellow]This only happens on first run. It downloads several GB "
        "and can take a while...[/]"
    )
    console.print()
    build_sandbox_image(DEFAULT_IMAGE)
    if not image_exists(client, DEFAULT_IMAGE):
        raise SandboxImageError("docker build finished, but Docker does not list the image")


def pull_docker_image() -> None:
    """Make the sandbox image available: build the default one, download any other."""
    from docker.errors import DockerException

    console = Console()
    client = check_docker_connection()

    image = load_settings().runtime.image

    if image_exists(client, image):
        logger.debug("Docker image already present locally: %s", image)
        _tag_pinned_image(client, image)
        return

    if image == DEFAULT_IMAGE:
        try:
            _provide_default_image(console, client)
        except (SandboxImageError, DockerException, OSError) as e:
            logger.debug("Failed to build docker image %s", image, exc_info=True)
            report_error("image_build_failed", e)
            _exit_without_image(
                console, "FAILED TO BUILD IMAGE", f"Could not build: {image}", str(e)
            )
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
            report_error("image_pull_failed", e)
            _exit_without_image(
                console, "FAILED TO PULL IMAGE", f"Could not download: {image}", str(e)
            )

    _tag_pinned_image(client, image)
    logger.info("Docker image %s ready", image)
    success_text = Text()
    success_text.append("Docker image ready", style="#22c55e")
    console.print(success_text)
    console.print()
