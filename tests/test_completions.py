# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
from __future__ import annotations

from typing import Any

from strix.interface.completions import completion_candidates, run_completions


def test_completion_offers_the_subcommands() -> None:
    assert completion_candidates(["re"]) == ["report"]
    assert "completions" in completion_candidates([""])
    assert "cloud" not in completion_candidates([])
    assert completion_candidates(["view", ""]) == []


def test_completion_scripts_cover_supported_shells(capsys: Any) -> None:
    for shell in ("zsh", "bash", "fish"):
        assert run_completions([shell]) == 0
        output = capsys.readouterr().out
        assert "completions --candidates" in output


def test_bash_completion_preserves_candidates_with_spaces(capsys: Any) -> None:
    assert run_completions(["bash"]) == 0
    output = capsys.readouterr().out
    assert 'COMPREPLY=("${candidates[@]}")' in output
    assert "while IFS= read -r candidate" in output
    assert "mapfile" not in output


def test_completion_rejects_unknown_shell(capsys: Any) -> None:
    assert run_completions(["powershell\x1b]52;c;payload\x07"]) == 2
    error = capsys.readouterr().err
    assert "Choose zsh, bash, or fish" in error
    assert "\x1b" not in error
    assert "\\x1b" in error


def test_completion_scripts_register_both_command_names(capsys: Any) -> None:
    registrations = {
        "zsh": "compdef _strix strix amberowl",
        "bash": "complete -F _strix_completion strix amberowl",
        "fish": "complete -c amberowl -f",
    }
    for shell, line in registrations.items():
        run_completions([shell])
        assert line in capsys.readouterr().out


def test_a_suffixed_install_completes_its_own_name(capsys: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr("sys.argv", ["/home/me/.local/bin/amberowl-dev"])
    for shell in ("zsh", "bash", "fish"):
        run_completions([shell])
        assert "amberowl-dev" in capsys.readouterr().out
