"""Errors raised by the Claude Code backend.

The taxonomy follows the design's failure table (docs/design/claude-code-backend.md §7):
a crash or EOF without a ``result`` is transient (respawn with ``--resume``); a protocol
violation is not (the agent fails with a message that names the CLI version).
"""

from __future__ import annotations


class ClaudeCodeError(Exception):
    """Base class for every Claude Code backend error."""


class ClaudeCodeProcessError(ClaudeCodeError):
    """The worker process died, closed stdout, or could not be started.

    Treated as transient by the engine: it respawns with ``--resume <session_id>``.
    """

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr_tail: str = "",
    ) -> None:
        self.returncode = returncode
        self.stderr_tail = stderr_tail
        detail = message
        if returncode is not None:
            detail = f"{detail} (exit code {returncode})"
        if stderr_tail.strip():
            tail = stderr_tail.strip()[-2000:]
            detail = f"{detail}\n--- claude stderr (tail) ---\n{tail}"
        super().__init__(detail)


class ClaudeCodeProtocolError(ClaudeCodeError):
    """The worker spoke something other than the stream-json protocol Strix expects.

    Unparseable or oversized lines, a missing ``system/init``, or an ``init`` that names
    a different model or session than the one requested. Not transient.
    """

    def __init__(self, message: str, *, cli_version: str | None = None) -> None:
        self.cli_version = cli_version
        suffix = f" [claude {cli_version}]" if cli_version else ""
        super().__init__(f"{message}{suffix}")


class ClaudeCodeResumeUnavailableError(ClaudeCodeProtocolError):
    """``--resume <id>`` started a different session than the one requested (design §4.6)."""


class ClaudeCodeControlError(ClaudeCodeError):
    """A control request sent by Strix was answered with ``subtype: "error"``."""

    def __init__(self, subtype: str, error: str) -> None:
        self.subtype = subtype
        self.error = error
        super().__init__(f"control request {subtype!r} failed: {error}")


class ClaudeCodeTimeoutError(ClaudeCodeError):
    """A control request sent by Strix got no answer in time."""


class ClaudeCodeRateLimitError(ClaudeCodeError):
    """The account's rate-limit window rejected the request (design §7).

    ``resets_at`` is epoch seconds when known; ``window`` is the CLI's
    ``rateLimitType`` (``five_hour``, ``seven_day``, ...).
    """

    def __init__(
        self,
        message: str,
        *,
        resets_at: int | None = None,
        window: str | None = None,
    ) -> None:
        self.resets_at = resets_at
        self.window = window
        super().__init__(message)


class ClaudeCodeAuthError(ClaudeCodeError):
    """The CLI is not logged in or its credentials expired. Not retryable (design §7)."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


__all__ = [
    "ClaudeCodeAuthError",
    "ClaudeCodeControlError",
    "ClaudeCodeError",
    "ClaudeCodeProcessError",
    "ClaudeCodeProtocolError",
    "ClaudeCodeRateLimitError",
    "ClaudeCodeResumeUnavailableError",
    "ClaudeCodeTimeoutError",
]
