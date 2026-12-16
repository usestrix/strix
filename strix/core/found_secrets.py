"""Secrets a scan finds in the target, kept out of the model context and the reports.

High-confidence formats (cloud keys, private keys, vendor tokens) seen in tool
output are stored in the secret vault as ``found.<kind>.<n>``. From then on the
existing masking shows the model ``{{secret:found.<kind>.<n>}}`` instead of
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

from strix.core.secrets_vault import get_vault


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
    ("llm_api_key", re.compile(r"\bsk-(?:ant|proj)-[A-Za-z0-9_-]{20,}"), 0),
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


def capture(text: str) -> str:
    """Vault every high-confidence secret in tool output; return the output with
    a one-line note for each secret seen for the first time.

    Masking afterwards (``vault.mask``) replaces the values by placeholders.
    """
    if not text or len(text) < 16:
        return text
    if text.startswith("data:") and ";base64," in text[:100]:
        return text  # an inline image: pixels, not credentials
    vault = get_vault()
    notes: list[str] = []
    for kind, pattern, group in _HIGH_CONFIDENCE:
        for match in pattern.finditer(text):
            value = match.group(group)
            name, is_new = vault.register_found(kind, value, describe(kind, value), limit=MAX_FOUND)
            if name is None:
                text = text.replace(value, f"[redacted {kind}: {fingerprint(value)}]")
            elif is_new:
                notes.append(
                    f"[strix: stored a found {kind} ({fingerprint(value)}) as "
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

    return _ASSIGNMENT.sub(assignment, text)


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
