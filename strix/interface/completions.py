# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Shell completion scripts and candidates for the command line."""

from __future__ import annotations

import sys

from strix.interface.branding import command
from strix.interface.terminal_text import sanitize_terminal_text


_ROOT_COMMANDS = ("auth", "gui", "doctor", "view", "report", "completions", "completion")


def run_completions(argv: list[str]) -> int:
    """Print a shell integration script or hidden completion candidates."""
    if argv and argv[0] == "--candidates":
        for candidate in completion_candidates(argv[1:]):
            sys.stdout.write(candidate + "\n")
        return 0
    if not argv or argv[0] in ("-h", "--help", "help"):
        name = command()
        sys.stdout.write(
            f"Usage: {name} completions <zsh|bash|fish>\n\n"
            "Enable tab completion for the current shell:\n"
            f"  zsh:  source <({name} completions zsh)\n"
            f"  bash: source <({name} completions bash)\n"
            f"  fish: {name} completions fish | source\n"
        )
        return 0
    shell = argv[0].lower()
    scripts = {"zsh": _zsh_script, "bash": _bash_script, "fish": _fish_script}
    generator = scripts.get(shell)
    if generator is None:
        sys.stderr.write(
            f"Unknown shell: {sanitize_terminal_text(shell)}. Choose zsh, bash, or fish.\n"
        )
        return 2
    sys.stdout.write(generator())
    return 0


def completion_candidates(words: list[str]) -> list[str]:
    """Return candidates for words after the executable: the subcommands."""
    if len(words) > 1:
        return []
    prefix = words[0] if words else ""
    return sorted(name for name in _ROOT_COMMANDS if name.startswith(prefix))


def _zsh_script() -> str:
    return r"""#compdef strix amberowl COMMAND
_strix() {
  local -a candidates
  candidates=("${(@f)$($words[1] completions --candidates "${words[@]:2}")}")
  _describe 'amberowl' candidates
}
compdef _strix strix amberowl COMMAND
""".replace("COMMAND", command())


def _bash_script() -> str:
    return r"""_strix_completion() {
  local -a candidates
  local candidate
  while IFS= read -r candidate; do
    candidates+=("$candidate")
  done < <("$1" completions --candidates "${COMP_WORDS[@]:1:$COMP_CWORD}")
  COMPREPLY=("${candidates[@]}")
  for candidate in "${COMPREPLY[@]}"; do
    if [[ $candidate == */ ]]; then
      if type compopt >/dev/null 2>&1; then
        compopt -o nospace
      fi
      break
    fi
  done
}
complete -F _strix_completion strix amberowl COMMAND
""".replace("COMMAND", command())


def _fish_script() -> str:
    return r"""function __strix_candidates
  set -l words (commandline -opc)
  command $words[1] completions --candidates $words[2..-1] (commandline -ct)
end
complete -c strix -f -a '(__strix_candidates)'
complete -c amberowl -f -a '(__strix_candidates)'
complete -c COMMAND -f -a '(__strix_candidates)'
""".replace("COMMAND", command())
