"""Secrets a scan finds in the target, kept out of the model context and the reports.

High-confidence formats (cloud keys, private keys, vendor tokens) seen in tool
output are stored in the secret vault as ``found.<kind>.<fingerprint>``. From then on the
existing masking shows the model ``{{secret:found.<kind>.<fingerprint>}}`` instead of
the value, and the tools substitute the value back when the agent sends it, so
the agent can still prove impact with a single in-scope request.

Reports never carry such a value: :func:`redact_for_report` turns it into a
partial form with its kind and a fingerprint, and also redacts signed JWTs and
``*_PASSWORD=`` / ``*_TOKEN=`` style assignments, which are too ambiguous to
vault (the agent's own session tokens, test payloads) but must not land in a
report verbatim.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from strix.core.secrets_vault import get_vault, is_inline_image


_PEM_KEY = r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
_PEM_END = r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"

# (kind, pattern, group holding the value). Each format is specific enough
# that a match in tool output is almost always a real credential.
_HIGH_CONFIDENCE: tuple[tuple[str, re.Pattern[str], int], ...] = (
    ("private_key", re.compile(rf"{_PEM_KEY}[\s\S]{{20,12000}}?{_PEM_END}"), 0),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), 0),
    (
        "aws_secret_key",
        re.compile(
            r"(?i:aws_secret_access_key)[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"
        ),
        1,
    ),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"),
        0,
    ),
    ("slack_token", re.compile(r"\bxox[abposr]-[0-9]{6,}-[A-Za-z0-9-]{10,}"), 0),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}"), 0),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*"), 0),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), 0),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"), 0),
    # Often a public browser key; the placeholder still works to test its limits.
    ("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"), 0),
    # Only the secret path: the host has to stay visible to the scope check.
    (
        "slack_webhook",
        re.compile(r"hooks\.slack\.com/services/(T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})"),
        1,
    ),
    ("llm_api_key", re.compile(r"\bsk-(?:ant|proj)-[A-Za-z0-9_-]{20,}"), 0),
    # The password inside a database or broker URL; user and host stay readable.
    (
        "db_password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)"
            r"://[^\s:/@'\"]{0,128}:([^\s@/'\"]{6,256})@[^\s'\"]"
        ),
        1,
    ),
    # Token and session signing keys in configuration: whoever holds one can
    # forge any user's session.
    (
        "signing_secret",
        re.compile(
            r"(?i:jwt[_-]?secret|jwt[_-]?key|secret[_-]?key[_-]?base|session[_-]?secret|"
            r"cookie[_-]?secret|token[_-]?secret)[\"']?\s*[=:]\s*[\"']([^\"'\s\\]{8,256})[\"']"
        ),
        1,
    ),
)

# A private key cut off by output bounding: a header and its base64 body with
# no END marker to vault it by. Only that body is redacted; a bare header in
# source code or docs is left alone.
_PARTIAL_PEM = re.compile(
    rf"{_PEM_KEY}(?:\s|\\n)*[A-Za-z0-9+/=]{{40,}}(?:(?:\s|\\n)+[A-Za-z0-9+/=]{{16,}})*"
    rf"(?!(?:\s|\\n)*{_PEM_END})"
)

# Report-only: a signed JWT (an unsigned alg:none token is a forged PoC
# artifact and stays readable) and upper-case secret assignments as in .env
# files and config dumps. Lower-case keys are left alone, so injection
# payloads such as password=' OR 1=1 are never touched.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{20,}")
# KEY=value, KEY:value, or KEY: "value" (also a quoted JSON key); "KEY: Required"
# prose is not an assignment. Bounded name parts keep matching linear.
_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])((?:export\s+)?[A-Z0-9_]{0,64}"
    r"(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]{0,64}"
    r"[\"']?)(\s*=\s*|:\s*(?=[\"'])|:(?=[^\s\"']))([\"']?)([^\s\"'\\]{8,})"
)
# Report-only: a quoted value under a credential key in JSON, JS or YAML
# ("apiKey": "...", password: '...'). Unquoted lower-case values are left alone.
_QUOTED_CREDENTIAL = re.compile(
    r"((?i:[\"']?(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|"
    r"access[_-]?token|auth[_-]?token|private[_-]?key)[\"']?)\s*[:=]\s*)"
    r"([\"'])([^\"'\\\s]{8,512})\2"
)
_FOUND_PLACEHOLDER = re.compile(
    r"\{\{secret:(found\.[A-Za-z0-9_.-]+)\}\}|\[masked:(found\.[A-Za-z0-9_.-]+)\]"
)

MAX_FOUND = 200


def partial(value: str) -> str:
    """A form that identifies ``value`` to its owner without disclosing it."""
    if value.startswith("-----BEGIN"):
        return value.split("-----", 2)[1].strip()  # e.g. "BEGIN RSA PRIVATE KEY"
    if len(value) < 20:
        return f"[redacted, {len(value)} chars]"
    return f"{value[:4]}…{value[-3:]}"


def fingerprint(value: str) -> str:
    """Short SHA-256 prefix: the same secret found twice gets the same id."""
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:12]


def describe(kind: str, value: str) -> str:
    return f"{partial(value)} ({kind}, {fingerprint(value)})"


# Placeholder and default values from docs and sample configs. Vaulting one
# would mask every later occurrence of a common word ("password", "postgres")
# in all output, so they stay visible; the model can still try them.
_PLACEHOLDER_WORDS = (
    "password",
    "passwd",
    "changeme",
    "change_me",
    "change-me",
    "example",
    "your",
    "secret",
    "placeholder",
    "dummy",
    "sample",
    "xxxx",
    "redacted",
    "masked",
)
_PLACEHOLDER_MARKERS = ("${", "{{", "<", "%s", "%(", "****", "...")
# fmt: off
_DEFAULT_VALUES = frozenset({
    "postgres", "postgresql", "root", "admin", "administrator", "user", "pass", "test",
    "testing", "mysql", "mariadb", "guest", "redis", "rabbitmq", "mongodb", "database",
    "default", "localhost", "production", "development", "staging", "internal", "external",
    "container", "application", "undefined", "required", "optional", "disabled", "enabled",
})
# fmt: on


# Kinds captured from free-form config values rather than a vendor key format.
_CONFIG_VALUE_KINDS = frozenset({"db_password", "signing_secret"})


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return (
        len(value) < 8
        or lowered in _DEFAULT_VALUES
        or any(word in lowered for word in _PLACEHOLDER_WORDS)
        or any(marker in value for marker in _PLACEHOLDER_MARKERS)
        or len(set(lowered)) < 4
    )


def capture(text: str) -> str:
    """Vault every high-confidence secret in tool output; return the output with
    a one-line note for each secret seen for the first time.

    Masking afterwards (``vault.mask``) replaces the values by placeholders.
    """
    if not text or len(text) < 16:
        return text
    if is_inline_image(text):
        return text
    vault = get_vault()
    notes: list[str] = []
    for kind, pattern, group in _HIGH_CONFIDENCE:
        for match in pattern.finditer(text):
            value = match.group(group)
            if kind in _CONFIG_VALUE_KINDS and _is_placeholder(value):
                continue  # a captured config value that is only a placeholder
            name, is_new = vault.register_found(kind, value, describe(kind, value), limit=MAX_FOUND)
            if name is None:
                text = text.replace(value, f"[redacted {kind}: {fingerprint(value)}]")
            elif is_new:
                notes.append(
                    f"[amberowl: stored a found {kind} ({fingerprint(value)}) as "
                    f"{{{{secret:{name}}}}}. Use the placeholder; tools substitute the value "
                    "when they send it. Use it only against in-scope targets.]"
                )
    text = _PARTIAL_PEM.sub("[truncated private key redacted]", text)
    if notes:
        text = text.rstrip("\n") + "\n" + "\n".join(notes)
    return text


def redact_for_report(text: str) -> str:
    """``text`` as it may be written to a report: no stored or found secret,
    signed JWT or secret assignment in full."""
    if not text:
        return text
    vault = get_vault()
    text = vault.mask(text)

    def found(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return vault.found_description(name) or "[redacted secret]"

    text = _FOUND_PLACEHOLDER.sub(found, text)
    text = _PARTIAL_PEM.sub("[truncated private key redacted]", text)
    text = _JWT.sub(lambda m: f"{m.group(0)[:10]}…{m.group(0)[-3:]} (signed JWT, redacted)", text)

    def assignment(match: re.Match[str]) -> str:
        key, sep, quote, value = match.groups()
        if value.startswith(("{{", "[masked", "[redacted", "$", "<", "%")):
            return match.group(0)
        return f"{key}{sep}{quote}[redacted, {len(value)} chars]"

    text = _ASSIGNMENT.sub(assignment, text)

    def quoted(match: re.Match[str]) -> str:
        key, quote, value = match.groups()
        if value.startswith(("{{", "[masked", "[redacted", "$", "<", "%")):
            return match.group(0)
        return f"{key}{quote}[redacted, {len(value)} chars]{quote}"

    return _QUOTED_CREDENTIAL.sub(quoted, text)


def redact_data_for_report(data: Any) -> Any:
    """:func:`redact_for_report` applied to every string in nested dicts and lists."""
    if isinstance(data, str):
        return redact_for_report(data)
    if isinstance(data, dict):
        items: dict[Any, Any] = data  # pyright: ignore[reportUnknownVariableType]
        return {key: redact_data_for_report(value) for key, value in items.items()}
    if isinstance(data, list | tuple):
        seq: list[Any] | tuple[Any, ...] = data  # pyright: ignore[reportUnknownVariableType]
        redacted = [redact_data_for_report(value) for value in seq]
        return redacted if isinstance(data, list) else tuple(redacted)
    return data
