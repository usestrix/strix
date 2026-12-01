"""Claude Code agent backend (``STRIX_LLM=claude-code/<model>``).

See docs/design/claude-code-backend.md. This package root re-exports only the protocol
client (WP2); the engine, tool bridge and event adapter live in their own modules and are
imported from there.
"""

from strix.llm.claude_code.errors import (
    ClaudeCodeControlError,
    ClaudeCodeError,
    ClaudeCodeProcessError,
    ClaudeCodeProtocolError,
    ClaudeCodeRateLimitError,
    ClaudeCodeResumeUnavailableError,
    ClaudeCodeTimeoutError,
)
from strix.llm.claude_code.process import (
    ClaudeCodeProcess,
    ControlRequestHandler,
    HookCallbackHandler,
    McpMessageHandler,
)


__all__ = [
    "ClaudeCodeControlError",
    "ClaudeCodeError",
    "ClaudeCodeProcess",
    "ClaudeCodeProcessError",
    "ClaudeCodeProtocolError",
    "ClaudeCodeRateLimitError",
    "ClaudeCodeResumeUnavailableError",
    "ClaudeCodeTimeoutError",
    "ControlRequestHandler",
    "HookCallbackHandler",
    "McpMessageHandler",
]
