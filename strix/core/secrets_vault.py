"""Credentials the user gives Strix, kept away from the LLM.

Agents only ever see placeholders: ``{{secret:alice.password}}`` for a stored
value and ``{{totp:alice}}`` for a one-time code. Tools that talk to the
target or run commands replace a placeholder with the real value right before
they act (:meth:`SecretVault.substitute`, plain string work, no model
involved). Everything on the way back is masked again (:meth:`mask`), and every
request to a model is scrubbed once more as a last line of defence
(:meth:`scrub_payload`), so a stored value never leaves this process in a
model request, a report, ``run.json`` or a log.

Values live in memory only. A resumed scan rebuilds the vault from the same
profiles and environment variables; nothing here is written to disk.

Masking finds the value itself and the encodings it usually travels in
(URL-encoded, JSON-escaped, HTML-escaped, base64, HTTP Basic). A raw match
becomes the placeholder again, so the agent can reuse it; an encoded match
becomes ``[masked:<name>]``, which is not a placeholder, because putting the
raw value back where an encoded one stood would change what is sent.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import shlex
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus


logger = logging.getLogger(__name__)

PLACEHOLDER_RE = re.compile(r"\{\{(secret|totp):([A-Za-z0-9_.-]{1,128})\}\}")
MIN_SECRET_CHARS = 6
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class UnknownPlaceholderError(ValueError):
    """A ``{{secret:...}}`` or ``{{totp:...}}`` placeholder names nothing stored."""


def totp_code(seed: str, period: int = 30, digits: int = 6, at: float | None = None) -> str:
    """RFC 6238 code for a base32 seed, as authenticator apps compute it."""
    key = base64.b32decode(seed.replace(" ", "").upper() + "=" * (-len(seed.replace(" ", "")) % 8))
    counter = struct.pack(">Q", int(time.time() if at is None else at) // period)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 10**digits
    return str(code).zfill(digits)


_DIGESTS = ("md5", "sha1", "sha256", "sha512")


def _encodings(value: str, username: str) -> dict[str, str]:
    """The forms ``value`` is commonly sent or echoed in, other than raw."""
    forms = {
        quote(value, safe=""),
        quote_plus(value, safe=""),
        json.dumps(value)[1:-1],
        html.escape(value, quote=True),
        base64.b64encode(value.encode()).decode(),
        base64.urlsafe_b64encode(value.encode()).decode().rstrip("="),
    }
    if username:
        basic = base64.b64encode(f"{username}:{value}".encode()).decode()
        forms.add(basic)
    # Unsalted digests: apps leak them in tokens and API responses, and a weak
    # password is recovered from one in seconds, so they count as the secret.
    # Salted, keyed or mixed-case forms are not covered.
    for algorithm in _DIGESTS:
        digest = hashlib.new(algorithm, value.encode(), usedforsecurity=False).hexdigest()
        forms.update((digest, digest.upper()))
    forms.discard(value)
    return {form: "encoded" for form in forms if form}


@dataclass
class SecretVault:
    """Name -> value store with masking and placeholder substitution."""

    _values: dict[str, str] = field(default_factory=dict[str, str])
    _totp_seeds: dict[str, str] = field(default_factory=dict[str, str])
    _usernames: dict[str, str] = field(default_factory=dict[str, str])
    hits: dict[str, int] = field(default_factory=dict[str, int])
    # (place, text digest, placeholder) already counted, so a leak that stays in
    # the conversation history counts once, not again on every later request.
    _counted: set[tuple[str, str, str]] = field(default_factory=set[tuple[str, str, str]])
    # Secrets the scan found in the target (strix.core.found_secrets): value ->
    # vault name, and name -> report-safe description (partial, kind, fingerprint).
    _found_names: dict[str, str] = field(default_factory=dict[str, str])
    _found_descriptions: dict[str, str] = field(default_factory=dict[str, str])
    _pattern: re.Pattern[str] | None = None
    _replacement: dict[str, str] = field(default_factory=dict[str, str])
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # -- registration --------------------------------------------------------------

    def register(self, name: str, value: str, *, username: str = "") -> bool:
        """Store ``value`` under ``name``; False when it is too short to be masked.

        A value under :data:`MIN_SECRET_CHARS` characters still works as a
        placeholder, but is not masked: those few characters would be masked
        wherever they happen to appear. A warning says so.
        """
        if not _NAME_RE.match(name):
            raise ValueError(f"secret name {name!r}: use 1-128 letters, digits, '_', '.', '-'")
        if not value:
            raise ValueError(f"secret {name} is empty")
        maskable = len(value) >= MIN_SECRET_CHARS
        if not maskable:
            logger.warning(
                "secret %s is shorter than %d characters: it is used, but not masked if echoed",
                name,
                MIN_SECRET_CHARS,
            )
        with self._lock:
            self._values[name] = value
            if username:
                self._usernames[name] = username
            self._pattern = None
        return maskable

    def register_found(
        self, kind: str, value: str, description: str, *, limit: int
    ) -> tuple[str | None, bool]:
        """Store a secret found in the target as ``found.<kind>.<n>``.

        Returns ``(name, is_new)``; the same value always gets the same name.
        ``(None, False)`` once ``limit`` found secrets are stored: the caller
        redacts the value instead, so the mask pattern stays small.
        """
        with self._lock:
            known = self._found_names.get(value)
            if known is not None:
                return known, False
            for existing, stored in self._values.items():
                if stored == value:
                    return existing, False  # already vaulted under the user's own name
            if len(self._found_names) >= limit:
                return None, False
            count = sum(1 for name in self._found_descriptions if name.startswith(f"found.{kind}."))
            name = f"found.{kind}.{count + 1}"
            # One lock hold: a concurrent caller never sees the name before
            # the value is masked.
            self._values[name] = value
            self._pattern = None
            self._found_names[value] = name
            self._found_descriptions[name] = description
        return name, True

    def found_description(self, name: str) -> str | None:
        """Report-safe description of a found secret, or None for any other name."""
        return self._found_descriptions.get(name)

    def register_totp(self, name: str, seed: str) -> None:
        """``{{totp:name}}`` yields the current code for ``seed``; the seed itself is masked."""
        totp_code(seed)  # an invalid seed fails here, at start-up, not mid-scan
        with self._lock:
            self._totp_seeds[name] = seed
        self.register(f"{name}.totp_seed", seed)

    def names(self) -> list[str]:
        return sorted(self._values)

    def totp_names(self) -> list[str]:
        return sorted(self._totp_seeds)

    def clear(self) -> None:
        with self._lock:
            self._values.clear()
            self._totp_seeds.clear()
            self._usernames.clear()
            self.hits.clear()
            self._counted.clear()
            self._found_names.clear()
            self._found_descriptions.clear()
            self._pattern = None

    def __bool__(self) -> bool:
        return bool(self._values or self._totp_seeds)

    # -- substitution ------------------------------------------------------------

    def resolve(self, kind: str, name: str) -> str:
        if kind == "totp":
            seed = self._totp_seeds.get(name)
            if seed is None:
                raise UnknownPlaceholderError(self._unknown(kind, name))
            return totp_code(seed)
        value = self._values.get(name)
        if value is None:
            raise UnknownPlaceholderError(self._unknown(kind, name))
        return value

    def _unknown(self, kind: str, name: str) -> str:
        known = [f"{{{{secret:{n}}}}}" for n in self.names() if not n.endswith(".totp_seed")]
        known += [f"{{{{totp:{n}}}}}" for n in self.totp_names()]
        return f"{{{{{kind}:{name}}}}} is not a stored secret. Available: " + (
            ", ".join(known) or "none"
        )

    def substitute(self, text: str) -> str:
        """``text`` with every placeholder replaced by its value; raises on an unknown one."""
        if "{{" not in text:
            return text
        return PLACEHOLDER_RE.sub(lambda m: self.resolve(m.group(1), m.group(2)), text)

    def substitute_request(
        self, url: str, headers: dict[str, str], body: str
    ) -> tuple[str, dict[str, str], str]:
        """An HTTP request's URL, header values and body with placeholders replaced."""
        return (
            self.substitute(url),
            {name: self.substitute(value) for name, value in headers.items()},
            self.substitute(body),
        )

    def substitute_shell(self, command: str) -> str:
        """``command`` with placeholders replaced so the shell sees each value verbatim.

        A placeholder outside quotes becomes a single-quoted word. Inside quotes
        the value is inserted as is, unless it holds a character that would end
        or change that quoting; then the call fails and asks for the
        placeholder outside quotes. Nothing is ever evaluated.
        """
        if "{{" not in command:
            return command
        states = _quote_states(command)
        out: list[str] = []
        last = 0
        for match in PLACEHOLDER_RE.finditer(command):
            value = self.resolve(match.group(1), match.group(2))
            before = command[: match.start()]
            if before.endswith("\\") or any(token in before for token in _UNTRACKED_QUOTING):
                raise UnknownPlaceholderError(
                    f"{match.group(0)} cannot be used after a backslash, a heredoc (<<), "
                    "$'...' or backticks; pass it as a plain argument or in quotes"
                )
            state = states[match.start()]
            if state == "none":
                inserted = shlex.quote(value)
            elif _fits_quotes(state, value):
                inserted = value
            else:
                raise UnknownPlaceholderError(
                    f"{match.group(0)} holds characters that cannot go inside "
                    f"{state} quotes; put the placeholder outside any quotes"
                )
            out += [command[last : match.start()], inserted]
            last = match.end()
        out.append(command[last:])
        return "".join(out)

    # -- masking -----------------------------------------------------------------

    def _compiled(self) -> tuple[re.Pattern[str] | None, dict[str, str]]:
        with self._lock:
            if self._pattern is None and self._values:
                replacement: dict[str, str] = {}
                maskable = {n: v for n, v in self._values.items() if len(v) >= MIN_SECRET_CHARS}
                for name, value in maskable.items():
                    for form in _encodings(value, self._usernames.get(name, "")):
                        replacement.setdefault(form, f"[masked:{name}]")
                for name, value in maskable.items():
                    replacement[value] = f"{{{{secret:{name}}}}}"
                ordered = sorted(replacement, key=len, reverse=True)
                if ordered:
                    self._pattern = re.compile("|".join(re.escape(form) for form in ordered))
                self._replacement = replacement
            return self._pattern, self._replacement

    def mask(self, text: str, *, count_as: str = "") -> str:
        """``text`` with every stored value (and its usual encodings) masked.

        ``count_as`` names the place masking happened; a non-empty value
        counts each distinct leak (a stored value in a given text) once, for
        the egress backstop where a hit means an earlier layer missed it.
        """
        pattern, replacement = self._compiled()
        if pattern is None or not text:
            return text

        if text.startswith("data:") and ";base64," in text[:100]:
            return text  # an inline image; scanning megabytes of pixels per turn finds nothing

        digest = (
            hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()[:16] if count_as else ""
        )

        def replace(match: re.Match[str]) -> str:
            masked = replacement[match.group(0)]
            if count_as:
                key = (count_as, digest, masked)
                with self._lock:
                    if key not in self._counted:
                        self._counted.add(key)
                        self.hits[count_as] = self.hits.get(count_as, 0) + 1
            return masked

        return pattern.sub(replace, text)

    def mask_data(self, data: Any, *, count_as: str = "") -> Any:
        """``mask`` applied to every string inside nested dicts, lists and tuples."""
        if isinstance(data, str):
            return self.mask(data, count_as=count_as)
        if isinstance(data, dict):
            items: dict[Any, Any] = data  # pyright: ignore[reportUnknownVariableType]
            return {k: self.mask_data(v, count_as=count_as) for k, v in items.items()}
        if isinstance(data, list | tuple):
            seq: list[Any] | tuple[Any, ...] = data  # pyright: ignore[reportUnknownVariableType]
            masked = [self.mask_data(v, count_as=count_as) for v in seq]
            return masked if isinstance(data, list) else tuple(masked)
        return data


# Shell constructs whose quoting ``_quote_states`` does not follow. A placeholder
# after one of them is refused rather than inserted on a wrong guess.
_UNTRACKED_QUOTING = ("<<", "$'", "`")


def _fits_quotes(state: str, value: str) -> bool:
    """Whether ``value`` can sit inside this kind of quotes without changing them."""
    if state == "single":
        return "'" not in value
    return not set(value) & set('"$`\\')


def _quote_states(command: str) -> list[str]:
    """For each position of ``command``: inside "none", "single" or "double" quotes."""
    states: list[str] = []
    state = "none"
    escaped = False
    for char in command:
        states.append(state)
        if escaped:
            escaped = False
        elif char == "\\" and state != "single":
            escaped = True
        elif state == "none" and char in "'\"":
            state = "single" if char == "'" else "double"
        elif (state == "single" and char == "'") or (state == "double" and char == '"'):
            state = "none"
    return states


def register_secret_specs(specs: list[str], vault: SecretVault | None = None) -> list[str]:
    """Register ``--secret`` values, ``NAME=env:VAR`` or ``NAME=file:PATH``; returns the specs.

    Only where a value comes from is accepted, never the value itself, so the
    command line, shell history and ``run.json`` (which keeps the specs for
    ``--resume``) never hold a secret. Raises ``ValueError`` with a user-facing
    message.
    """
    vault = get_vault() if vault is None else vault
    for spec in specs:
        name, sep, source = spec.partition("=")
        kind, colon, ref = source.partition(":")
        if not sep or not colon or kind not in {"env", "file"} or not ref:
            raise ValueError(
                f"{spec.split('=', 1)[0]}=...: expected NAME=env:VARIABLE or NAME=file:PATH "
                "(a value on the command line would end up in shell history)"
            )
        if kind == "env":
            value = os.environ.get(ref, "")
            if not value:
                raise ValueError(f"{name}: environment variable {ref} is not set or empty")
        else:
            path = Path(ref).expanduser()
            try:
                value = path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError) as error:
                raise ValueError(f"{name}: cannot read {path}: {error}") from error
        vault.register(name, value)
    return list(specs)


_VAULT = SecretVault()


def get_vault() -> SecretVault:
    """The process-wide vault every tool and the model boundary share."""
    return _VAULT
