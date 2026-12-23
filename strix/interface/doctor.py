"""``strix doctor``: check what a scan needs from this computer before starting one."""

from __future__ import annotations

import getpass
import importlib
import os
import platform
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import uuid
import webbrowser
from pathlib import Path
from typing import Any, NamedTuple

from docker.errors import DockerException
from rich.console import Console
from rich.prompt import Confirm

from strix.config import load_settings
from strix.interface.branding import command
from strix.interface.fork_update import former_install
from strix.interface.update_check import restart_env
from strix.interface.utils import image_exists
from strix.runtime.docker_connection import DockerConnectionError, connect_docker


# The sandbox image unpacked, with room for what a scan writes into it.
_IMAGE_SPACE_GB = 10
_TEXT_BROWSERS = frozenset({"www-browser", "links", "elinks", "lynx", "w3m"})
# These hand the link to whatever browser is there, which can be none.
_OPENERS = frozenset({"xdg-open", "gio", "gvfs-open"})
_FIREFOX_ESR_SYSTEMS = frozenset({"debian", "kali", "parrot", "raspbian", "devuan"})
_LINUX_BROWSERS = (
    "x-www-browser",
    "firefox",
    "firefox-esr",
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "brave-browser",
    "microsoft-edge",
)


class Check(NamedTuple):
    name: str
    ok: bool
    detail: str
    fix: str = ""
    # A scan can run without the optional ones.
    required: bool = True


def has_browser() -> bool:
    """Whether a link can open in a graphical browser on this computer."""
    try:
        browser = webbrowser.get()
    except webbrowser.Error:
        return False
    name = Path(str(getattr(browser, "name", ""))).name
    if name in _TEXT_BROWSERS:
        # On WSL this name can lead to the browser of Windows.
        return os.path.realpath(shutil.which(name) or "").endswith("wslview")
    if name not in _OPENERS or any(shutil.which(known) for known in _LINUX_BROWSERS):
        return True
    settings = shutil.which("xdg-settings")
    if settings is None:
        return True
    try:
        answer = subprocess.run(  # noqa: S603
            [settings, "get", "default-web-browser"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env=restart_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return True
    return bool(answer.stdout.strip())


def _has_display() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _install_command() -> list[str]:
    """How this Linux installs a browser and what opens links in it, if that is known."""
    if platform.system() != "Linux":
        return []
    try:
        system = platform.freedesktop_os_release().get("ID", "")
    except OSError:
        system = ""
    firefox = "firefox-esr" if system in _FIREFOX_ESR_SYSTEMS else "firefox"
    managers = (
        ("apt-get", "install", firefox),
        ("dnf", "install", "firefox"),
        ("pacman", "-S", "firefox"),
        ("zypper", "install", "MozillaFirefox"),
    )
    for manager, verb, browser in managers:
        if shutil.which(manager):
            root = os.geteuid() == 0
            return [*([] if root else ["sudo"]), manager, verb, browser, "xdg-utils"]
    return []


def browser_check() -> Check:
    if has_browser():
        return Check("Web browser", ok=True, detail="links open by themselves", required=False)
    fix = "The web GUI needs one."
    if platform.system() == "Linux" and not _has_display():
        fix += " This shell has no graphical display: use the browser of another computer."
    elif command := _install_command():
        fix += f" Install it with: {shlex.join(command)}"
    return Check("Web browser", ok=False, detail="none found", fix=fix, required=False)


def _login_name() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "<user>"


def _install(command: list[str]) -> None:
    # Ctrl-C goes to the package manager, which ends in good order. Python would kill
    # it a moment later. SIG_IGN is no way out: the package manager would inherit it.
    previous = signal.signal(signal.SIGINT, lambda _signal, _frame: None)
    try:
        subprocess.run(command, check=True, env=restart_env())  # noqa: S603
    finally:
        signal.signal(signal.SIGINT, previous)


def _agrees(console: Console) -> bool:
    try:
        return Confirm.ask("Install it now?", console=console, default=True)
    except (KeyboardInterrupt, EOFError):
        console.print("\nCancelled.")
        sys.exit(130)


def prepare_browser(port: int, *, may_ask: bool) -> bool:
    """See to it that the web GUI has a browser. Returns whether one can open here."""
    if has_browser():
        return True
    console = Console(highlight=False, soft_wrap=True)
    console.print("The web GUI needs a web browser, and this computer has none.", style="yellow")
    if platform.system() == "Linux" and not _has_display():
        # The page only answers to 127.0.0.1, so another computer needs a tunnel.
        console.print("Open the page on your own computer. Run this there first:")
        address = f"{_login_name()}@{socket.gethostname()}"
        console.print(f"  ssh -L {port}:127.0.0.1:{port} {address}", markup=False)
        console.print("Then open the address below in its browser.")
        return False
    command = _install_command()
    if command:
        console.print(f"  {shlex.join(command)}", markup=False)
    if command and may_ask and _agrees(console):
        try:
            # The package manager lists what it installs and asks for the password itself.
            _install(command)
        except (OSError, subprocess.CalledProcessError) as exc:
            console.print(f"The installation failed: {exc}", style="red", markup=False)
        # Python looks for browsers only once.
        importlib.reload(webbrowser)
        if has_browser():
            return True
    console.print("Install a browser, or open the address below in one yourself.")
    return False


def _docker_checks() -> list[Check]:
    if shutil.which("docker") is None:
        return [
            Check(
                "Docker",
                ok=False,
                detail="the docker command was not found",
                fix="Install Docker: https://docs.docker.com/get-docker/",
            )
        ]
    try:
        client = connect_docker()
    except DockerConnectionError as exc:
        fix = "Start Docker. If it runs, check that your user may use it (docker info)."
        return [Check("Docker", ok=False, detail=f"no answer at {exc.endpoint.label}", fix=fix)]
    image = str(load_settings().runtime.image)
    checks = [Check("Docker", ok=True, detail="running")]
    try:
        info = client.info()
        # WSL can have two, Docker Desktop and its own, each with its own images.
        if system := info.get("OperatingSystem"):
            checks = [Check("Docker", ok=True, detail=f"running ({system})")]
        if image_exists(client, image):
            found = Check("Sandbox image", ok=True, detail="downloaded")
        elif _has_content(client, image):
            detail = "downloaded, under another name"
            fix = "The next scan adds the name amberowl uses now, without a new download."
            found = Check("Sandbox image", ok=True, detail=detail, fix=fix)
        else:
            checks.extend(_space_check(str(info.get("DockerRootDir", ""))))
            fix = "The first scan downloads it, which can take a few minutes."
            found = Check(
                "Sandbox image", ok=False, detail="not downloaded yet", fix=fix, required=False
            )
    except (DockerException, OSError) as exc:
        return [*checks, Check("Sandbox image", ok=False, detail=str(exc))]
    finally:
        client.close()
    return [*checks, found]


def _has_content(client: Any, image: str) -> bool:
    """Whether Docker has the image pinned by its digest under any name.

    Docker finds an image only by the name it was pulled with.
    """
    _, _, digest = image.partition("@")
    if not digest:
        return False
    names = [name for found in client.api.images() for name in found.get("RepoDigests") or ()]
    return any(name.endswith(f"@{digest}") for name in names)


def _space_check(docker_folder: str) -> list[Check]:
    """Room for the sandbox image, where this computer can tell."""
    if os.environ.get("DOCKER_HOST", "").startswith(("tcp://", "ssh://")):
        return []
    folder = Path(docker_folder)
    if not docker_folder or not folder.exists():
        if platform.system() == "Linux":
            return []  # Docker runs elsewhere.
        folder = Path.home()  # Docker Desktop keeps its disk there.
    try:
        free = shutil.disk_usage(folder).free / 1e9
    except OSError:
        return []
    ok = free >= _IMAGE_SPACE_GB
    fix = "" if ok else f"The sandbox image needs about {_IMAGE_SPACE_GB} GB."
    return [Check("Disk space", ok=ok, detail=f"{free:.0f} GB free", fix=fix, required=False)]


def _git_check() -> Check:
    if shutil.which("git"):
        return Check("git", ok=True, detail="found", required=False)
    fix = "Install git to scan repositories by their address."
    return Check("git", ok=False, detail="not found", fix=fix, required=False)


def _folder_check() -> Check:
    folder = Path.cwd()
    # Not tempfile: on Windows it tries a folder without access again and again.
    probe = folder / f".amberowl-{uuid.uuid4().hex}"
    try:
        probe.touch(exist_ok=False)
        probe.unlink()
    except OSError as exc:
        fix = "Start amberowl in a folder you may write to."
        return Check("Run folder", ok=False, detail=f"{folder}: {exc.strerror}", fix=fix)
    return Check("Run folder", ok=True, detail=f"runs are saved under {folder}")


def _former_install_check() -> list[Check]:
    if not (fix := former_install()):
        return []
    detail = "an unused one from before the package was named amberowl"
    fix = f"Free the space with: {fix}"
    return [Check("Old installation", ok=False, detail=detail, fix=fix, required=False)]


def run_doctor(argv: list[str]) -> int:
    console = Console(highlight=False)
    if argv:
        asked = argv[0] in ("-h", "--help", "help")
        console.print(f"Usage: {command()} doctor\n\nCheck what a scan needs from this computer.")
        return 0 if asked else 2
    checks = [*_docker_checks(), _folder_check(), browser_check(), _git_check()]
    checks += _former_install_check()
    for check in checks:
        mark, style = ("missing", "red") if check.required else ("note", "yellow")
        if check.ok:
            mark, style = "ok", "green"
        console.print(f"[{style}]{mark:<8}[/]{check.name}: ", end="")
        console.print(check.detail, markup=False, soft_wrap=True)
        if check.fix:
            console.print(f"        {check.fix}", style="dim", markup=False, soft_wrap=True)
    failed = any(not check.ok and check.required for check in checks)
    console.print(
        "\nA scan cannot run yet." if failed else "\nReady to scan.",
        style="bold red" if failed else "bold green",
    )
    return 1 if failed else 0


__all__ = ["browser_check", "has_browser", "prepare_browser", "run_doctor"]
