"""People read amberowl everywhere; packages and variables keep their old name."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from strix.interface.branding import command
from strix.interface.cli_args import parse_arguments
from strix.telemetry import posthog, report_error, scarf


if TYPE_CHECKING:
    from collections.abc import Iterator


ROOT = Path(__file__).resolve().parents[1]
# Names that cannot change without breaking installs, settings and saved scans.
KEPT = re.compile(r"STRIX_\w+|\.strix\b|strix_runs|usestrix/strix")


@pytest.mark.parametrize(
    ("started_as", "shown"),
    [
        ("/usr/local/bin/amberowl", "amberowl"),
        ("/usr/local/bin/strix", "amberowl"),
        ("/home/me/.local/bin/strix-dev", "amberowl-dev"),
        ("/home/me/.local/bin/amberowl-dev", "amberowl-dev"),
        ("amberowl.exe", "amberowl"),
        ("/repo/strix/interface/main.py", "amberowl"),
        ("", "amberowl"),
    ],
)
def test_hints_name_the_installed_command(
    started_as: str, shown: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", [started_as])
    assert command() == shown


def test_a_packaged_binary_names_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "argv", ["/opt/strix-1.0-linux"])
    assert command() == "strix-1.0-linux"


def test_the_help_does_not_say_strix(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "--help"])
    with pytest.raises(SystemExit):
        parse_arguments(["--help"])
    text = KEPT.sub("", capsys.readouterr().out)
    assert "amberowl" in text
    assert re.findall(r".*strix.*", text, re.IGNORECASE) == []


def test_the_built_viewer_does_not_say_strix() -> None:
    static = ROOT / "strix" / "interface" / "viewer" / "static"
    gui = ROOT / "strix" / "interface" / "web" / "static"
    pages = [
        static / "index.html",
        *static.glob("assets/*.js"),
        *gui.glob("*.html"),
        *gui.glob("*.js"),
    ]
    assert len(pages) > 3
    for page in pages:
        # The licence notices and the copyright line of the start page name the original,
        # nothing else does.
        text = re.sub(
            r"(?:Original:|Based on|Contains code from) Strix, © 2025 OmniSecure",
            "",
            page.read_text(encoding="utf-8"),
        )
        assert not re.findall(r"\bS(?:trix|TRIX)\b|strix\.ai|\bstrix (?:view|gui|auth)\b", text), (
            page.name
        )


def test_nothing_connects_to_a_strix_server() -> None:
    """A merge from upstream must not bring one of these addresses back."""
    server = re.compile(r"[\w.-]*(?:strix\.ai|scarf\.sh|posthog\.com)")
    # The upstream self-update is never called here, it only prints this address.
    known = {"strix/interface/update_check.py": {"strix.ai"}}
    found = {
        path.relative_to(ROOT).as_posix(): hosts
        for path in (ROOT / "strix").rglob("*.py")
        if (hosts := set(server.findall(path.read_text(encoding="utf-8"))))
    }
    assert found == known


def test_usage_statistics_are_never_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[object] = []
    monkeypatch.setenv("STRIX_TELEMETRY", "1")
    # Recorded, not raised: the original senders swallow every exception.
    monkeypatch.setattr("requests.sessions.Session.request", lambda *args, **_: sent.append(args))
    report_error("scan_failed", RuntimeError("x"))
    for backend in (posthog, scarf):
        assert backend._send("scan_started", {}) is False
    assert sent == []


def _shown_texts(path: Path) -> Iterator[str]:
    """Every string in a module except its docstrings."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
    }
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
        ):
            yield node.value


# The name as a word, or the old command with something behind it.
OLD_NAME = re.compile(
    r"\bS(?:trix|TRIX)\b|\bstrix(?:: | --|\]| (?:auth|cloud|gui|doctor|view|report|completions)\b)"
)


def test_no_text_in_the_code_says_strix() -> None:
    # The upstream self-update is never called here.
    unused = ROOT / "strix" / "interface" / "update_check.py"
    found = [
        f"{path.relative_to(ROOT)}: {text[:80]!r}"
        for path in sorted((ROOT / "strix").rglob("*.py"))
        if path != unused
        for text in _shown_texts(path)
        if OLD_NAME.search(text)
    ]
    assert found == []


def test_the_terminal_program_does_not_say_strix() -> None:
    sources = (ROOT / "strix" / "interface" / "tui").rglob("*.go")
    found = [
        f"{path.name}: {text}"
        for path in sources
        if not path.name.endswith("_test.go")
        for text in re.findall(r'"[^"\n]*"', path.read_text(encoding="utf-8"))
        if OLD_NAME.search(text)
    ]
    assert found == []
