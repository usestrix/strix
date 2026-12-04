"""Read the sandbox files a command names, without executing shell input.

The check is told what a command would run. Shell has no end of ways to start a
file (a wrapper, a pipe, a prefix assignment), so besides the direct interpreter
forms every file the command names is offered, and the reader keeps the text ones.
"""

from __future__ import annotations

import logging
import posixpath
import re
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.workspace_paths import sandbox_path_str


if TYPE_CHECKING:
    from agents.sandbox.types import ExecResult


logger = logging.getLogger(__name__)

_MAX_FILE_BYTES = 64 * 1024
_MAX_TOTAL_FILE_BYTES = 128 * 1024


def _script_argument(name: str, args: list[str], cwd: str) -> list[str]:
    while args and args[0].startswith("-"):
        option = args.pop(0)
        if option in {"-", "-c", "-m", "-e", "--eval"}:
            if option == "-c" and name in {"bash", "sh", "zsh", "dash"} and args:
                return script_paths(args[0], cwd)
            return []
        if option in {"-W", "-X", "-r", "--require", "--import"} and args:
            args.pop(0)
        if option == "--":
            break
    # `bash < x.sh` runs the file as surely as `bash x.sh`.
    if args[:1] == ["<"]:
        args = args[1:]
    if not args or args[0].startswith(("<", ">")):
        return []
    return [posixpath.normpath(posixpath.join(cwd, args[0]))]


def _without_heredocs(command: str) -> str:
    lines = command.splitlines(keepends=True)
    result: list[str] = []
    delimiter: str | None = None
    for line in lines:
        if delimiter is not None:
            if line.strip() == delimiter:
                delimiter = None
            continue
        result.append(line)
        match = re.search(r"<<-?\s*(['\"]?)(\w+)\1", line)
        if match:
            delimiter = match[2]
    return "".join(result)


_INTERPRETER_RE = re.compile(r"(?:python(?:\d+(?:\.\d+)*)?|bash|sh|zsh|dash|node|ruby|perl)")


def _interpreter(tokens: list[str]) -> int | None:
    return next(
        (i for i, t in enumerate(tokens) if _INTERPRETER_RE.fullmatch(posixpath.basename(t))),
        None,
    )


_MAX_PATHS = 8
_NAMED_FILE_RE = re.compile(r"(?:^~?\.{0,2}/|/|\.[A-Za-z0-9]{1,5}$)")


def _named_files(args: list[str], cwd: str, depth: int) -> list[str]:
    """Every argument that reads as a file, wherever it sits in the command."""
    paths: list[str] = []
    written = False
    for arg in args:
        if arg in {">", ">>", ">&", "&>"}:
            written = True
            continue
        target, written = written, False
        if target or arg.startswith("-") or "://" in arg or "=" in arg:
            continue
        if _NAMED_FILE_RE.search(arg):
            paths.append(posixpath.normpath(posixpath.join(cwd, arg)))
        # A quoted string can be a command of its own: sh -c '...', eval "...".
        if depth < 2 and re.search(r"\s", arg):
            paths.extend(script_paths(arg, cwd, _depth=depth + 1))
    return paths


def script_paths(command: str, workdir: str = ".", *, _depth: int = 0) -> list[str]:
    """Extract the literal file paths a shell command chain names."""
    try:
        lexer = shlex.shlex(_without_heredocs(command), posix=True, punctuation_chars="();<>|&\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return []
    paths: list[str] = []
    segment: list[str] = []
    cwd = workdir
    for token in [*tokens, ";"]:
        if token.strip() and token not in {";", "&&", "||", "|", "(", ")"}:
            segment.append(token)
            continue
        if not segment:
            continue
        executable, *args = segment
        segment_tokens, segment = segment, []
        if executable == "cd" and len(args) == 1:
            cwd = posixpath.normpath(posixpath.join(cwd, args[0]))
            continue
        name = posixpath.basename(executable)
        named = _named_files(segment_tokens, cwd, _depth)
        if executable in {".", "source"}:
            if args:
                paths.append(posixpath.normpath(posixpath.join(cwd, args[0])))
        elif (at := _interpreter(segment_tokens)) is not None:
            # The interpreter can sit behind any wrapper: sudo, env, timeout, a prefix assignment.
            name = posixpath.basename(segment_tokens[at])
            paths.extend(_script_argument(name, segment_tokens[at + 1 :], cwd))
        else:
            path = executable if executable.startswith(("./", "../", "/")) else ""
            if path:
                paths.append(posixpath.normpath(posixpath.join(cwd, path)))
        paths.extend(named)
    usable = dict.fromkeys(path for path in paths if not any(c in path for c in "$`*?[]\n&|;"))
    return list(usable)[:_MAX_PATHS]


async def _file_size(session: Any, path: str) -> int | None:
    result = await session.exec("stat", "-L", "-c", "%s", "--", path, shell=False)
    if not result.ok():
        return None
    return int(result.stdout.decode().strip())


async def _file_prefix(session: Any, path: str, limit: int) -> bytes | None:
    workspace_path = sandbox_path_str(await session._validate_path_access(Path(path)))
    result: ExecResult = await session.exec(
        "head",
        "-c",
        str(limit),
        "--",
        "./-" if workspace_path == "-" else workspace_path,
        shell=False,
        timeout=10,
    )
    return result.stdout if result.ok() else None


async def command_files(
    session: Any, args: dict[str, Any]
) -> tuple[dict[str, str], dict[str, int]]:
    """Return file text within the byte budget, and observed sizes of incomplete files."""
    if session is None or not isinstance(args.get("cmd"), str):
        return {}, {}
    workdir = args.get("workdir") or "."
    if not isinstance(workdir, str):
        return {}, {}
    files: dict[str, str] = {}
    truncated: dict[str, int] = {}
    bytes_read = 0
    for path in script_paths(args["cmd"], workdir):
        limit = min(_MAX_FILE_BYTES, _MAX_TOTAL_FILE_BYTES - bytes_read)
        try:
            size = await _file_size(session, path)
            if size is None:
                continue
            if not limit or size > limit:
                truncated[path] = size
                if not limit:
                    continue
                data = await _file_prefix(session, path, limit)
            else:
                with await session.read(Path(path)) as stream:
                    data = stream.read(limit + 1)
        except Exception:  # noqa: BLE001 - unavailable context must not prevent judging.
            logger.debug("Could not read an approval script", exc_info=True)
            continue
        if not isinstance(data, bytes):
            continue
        if len(data) > limit:
            truncated.setdefault(path, len(data))
            data = data[:limit]
        bytes_read += len(data)
        if b"\x00" in data:
            continue
        try:
            files[path] = data.decode("utf-8", errors="replace" if path in truncated else "strict")
        except UnicodeDecodeError:
            continue
    logger.debug(
        "Action approval file reads: bytes=%d, files_truncated=%d", bytes_read, len(truncated)
    )
    return files, truncated
