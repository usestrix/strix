"""Global runtime secret redactor across tool outputs, logs, TUI, transcripts, and reports."""

from __future__ import annotations

import base64
import dataclasses
import json
import logging
import re
import threading
from typing import Any
from urllib.parse import quote, quote_plus


REDACTED = "[REDACTED]"
_DEFAULT_MIN_LENGTH = 4
_MIN_ENCODED_VARIANT_LENGTH = 6
_PEM_HEADER_RE = re.compile(r"^-----BEGIN [^-]+-----$|^-----END [^-]+-----$")
_PCT_HEX_RE = re.compile(r"%[0-9A-F]{2}")


def _percent_encoding_pattern(encoded: str) -> str:
    """Regex matching ``encoded`` with case-insensitive ``%XX`` hex escapes."""
    parts: list[str] = []
    pos = 0
    for match in _PCT_HEX_RE.finditer(encoded):
        if match.start() > pos:
            parts.append(re.escape(encoded[pos : match.start()]))
        hex_pair = match.group(0)
        parts.append(f"(?i:{re.escape(hex_pair)})")
        pos = match.end()
    if pos < len(encoded):
        parts.append(re.escape(encoded[pos:]))
    return "".join(parts)


def _secret_patterns(secret: str, *, min_length: int) -> set[tuple[int, str]]:
    """Generate ``(sort_len, regex)`` patterns for raw and encoded forms of ``secret``."""
    patterns: set[tuple[int, str]] = set()

    def _add_literal(candidate: str, *, minimum: int = min_length) -> None:
        if len(candidate) >= minimum:
            patterns.add((len(candidate), re.escape(candidate)))

    def _add_percent_encoded(candidate: str, *, minimum: int = min_length) -> None:
        if len(candidate) >= minimum:
            patterns.add((len(candidate), _percent_encoding_pattern(candidate)))

    if len(secret) < min_length:
        return patterns

    _add_literal(secret)
    stripped = secret.strip()
    if stripped and stripped != secret:
        _add_literal(stripped)

    for base in {secret, stripped} if stripped else {secret}:
        if len(base) < min_length:
            continue
        _add_percent_encoded(quote(base, safe=""))
        _add_percent_encoded(quote_plus(base))

        raw_bytes = base.encode("utf-8")
        b64_std = base64.b64encode(raw_bytes).decode("ascii")
        _add_literal(b64_std, minimum=_MIN_ENCODED_VARIANT_LENGTH)
        _add_literal(b64_std.rstrip("="), minimum=_MIN_ENCODED_VARIANT_LENGTH)

        b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        _add_literal(b64_url, minimum=_MIN_ENCODED_VARIANT_LENGTH)
        _add_literal(b64_url.rstrip("="), minimum=_MIN_ENCODED_VARIANT_LENGTH)

        json_escaped = json.dumps(base)[1:-1]
        if json_escaped != base:
            _add_literal(json_escaped)

    if "\n" in secret or "\r" in secret:
        body_lines = [
            line.strip()
            for line in secret.splitlines()
            if line.strip() and not _PEM_HEADER_RE.match(line.strip())
        ]
        for line in body_lines:
            _add_literal(line, minimum=_MIN_ENCODED_VARIANT_LENGTH)
        if len(body_lines) > 1:
            joined = "".join(body_lines)
            _add_literal(joined, minimum=_MIN_ENCODED_VARIANT_LENGTH)

    return patterns


class SecretRedactor:
    """Thread-safe registry of resolved secret values and their encoded forms."""

    def __init__(
        self,
        *,
        min_length: int = _DEFAULT_MIN_LENGTH,
        replacement: str = REDACTED,
    ) -> None:
        self._min_length = min_length
        self._replacement = replacement
        self._lock = threading.RLock()
        self._variants: set[tuple[int, str]] = set()
        self._pattern: re.Pattern[str] | None = None

    @property
    def has_secrets(self) -> bool:
        with self._lock:
            return bool(self._variants)

    def add(self, secret: str | None) -> None:
        """Register ``secret`` (and its common encodings) for redaction."""
        if not isinstance(secret, str) or not secret:
            return
        new_patterns = _secret_patterns(secret, min_length=self._min_length)
        if not new_patterns:
            return
        with self._lock:
            before = len(self._variants)
            self._variants.update(new_patterns)
            if len(self._variants) != before:
                self._pattern = None

    def add_basic_auth(self, username: str | None, password: str | None) -> None:
        """Register HTTP Basic ``username:password`` (and its Base64 form)."""
        if isinstance(username, str) and isinstance(password, str) and username and password:
            self.add(f"{username}:{password}")

    def clear(self) -> None:
        with self._lock:
            self._variants.clear()
            self._pattern = None

    def _compiled(self) -> re.Pattern[str] | None:
        with self._lock:
            if not self._variants:
                return None
            if self._pattern is None:
                ordered = sorted(self._variants, key=lambda item: item[0], reverse=True)
                self._pattern = re.compile("|".join(expr for _, expr in ordered))
            return self._pattern

    def redact_text(self, text: str) -> str:
        """Scrub all registered secrets and encodings from ``text``."""
        if not text:
            return text
        pattern = self._compiled()
        if pattern is None:
            return text
        return pattern.sub(self._replacement, text)

    def redact_value(self, value: Any) -> Any:
        """Recursively scrub strings inside dicts, lists, and tuples."""
        if not self.has_secrets:
            return value
        return self._redact_obj(value)

    def _redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {
                (self.redact_text(k) if isinstance(k, str) else k): self._redact_obj(v)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._redact_obj(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_obj(item) for item in value)
        return value

    def redact_tool_output(self, output: Any) -> Any:
        """Scrub a tool's return value (plain str, structured list/dict, or SDK output items)."""
        if not self.has_secrets:
            return output
        if isinstance(output, str):
            return self.redact_text(output)
        if isinstance(output, dict | list | tuple):
            return self._redact_tool_container(output)
        return self._redact_tool_item(output)

    def _redact_tool_container(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            # Preserve binary image payloads untouched unless text fields exist.
            if value.get("type") in {"image", "input_image", "output_image"}:
                return {
                    k: (v if k in {"image_url", "data"} else self._redact_tool_container(v))
                    for k, v in value.items()
                }
            return {
                (self.redact_text(k) if isinstance(k, str) else k): self._redact_tool_container(v)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._redact_tool_container(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_tool_container(item) for item in value)
        return self._redact_tool_item(value)

    def _redact_tool_item(self, item: Any) -> Any:
        # Handle openai-agents ToolOutputText (dataclass / pydantic model with .text)
        text = getattr(item, "text", None)
        if isinstance(text, str):
            redacted = self.redact_text(text)
            if redacted == text:
                return item
            if dataclasses.is_dataclass(item) and not isinstance(item, type):
                return dataclasses.replace(item, text=redacted)
            if hasattr(item, "model_copy"):
                return item.model_copy(update={"text": redacted})
        return item


_global_redactor = SecretRedactor()


def get_global_redactor() -> SecretRedactor:
    return _global_redactor


def register_secret(secret: str | None) -> None:
    _global_redactor.add(secret)


def register_basic_auth(username: str | None, password: str | None) -> None:
    _global_redactor.add_basic_auth(username, password)


def redact_text(text: str) -> str:
    return _global_redactor.redact_text(text)


def redact_value(value: Any) -> Any:
    return _global_redactor.redact_value(value)


def redact_tool_output(output: Any) -> Any:
    return _global_redactor.redact_tool_output(output)


def reset_global_redactor() -> None:
    _global_redactor.clear()


class RedactingFormatter(logging.Formatter):
    """Logging formatter that scrubs registered secrets from the final rendered line."""

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return _global_redactor.redact_text(rendered)


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs registered secrets from ``LogRecord`` messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not _global_redactor.has_secrets:
            return True
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        redacted = _global_redactor.redact_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = None
        if isinstance(record.exc_text, str):
            record.exc_text = _global_redactor.redact_text(record.exc_text)
        return True
