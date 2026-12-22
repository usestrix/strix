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
(URL-encoded, JSON-escaped, HTML-escaped, base64, HTTP Basic), as well as the
token inside an ``Authorization`` value and the session ids inside a cookie
string. A raw match becomes the placeholder again, so the agent can reuse it; an encoded match
becomes ``[masked:<name>]``, which is not a placeholder, because putting the
raw value back where an encoded one stood would change what is sent.
"""

from __future__ import annotations

import base64
import binascii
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
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import quote, quote_plus


if TYPE_CHECKING:
    from collections.abc import Callable, Iterable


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


# Characters that stay as they are in a URL path.
_PATH_SAFE = "/:@!$&'()*+,;=~"

# Shorter base64 pieces could match unrelated text.
_MIN_BASE64_CORE = 8


def _base64_cores(value: bytes) -> set[str]:
    """What ``value`` looks like inside a longer base64 text, at each byte offset.

    The first and last characters also depend on the neighbouring bytes, so they
    are left out.
    """
    cores: set[str] = set()
    for offset, skipped in ((0, 0), (1, 2), (2, 3)):
        whole = (offset + len(value)) * 8 // 6
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            core = encode(bytes(offset) + value).decode()[skipped:whole]
            if len(core) >= _MIN_BASE64_CORE:
                cores.add(core)
    return cores


def _lower_hex(text: str) -> str:
    return re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), text)


def _encodings(value: str, username: str) -> set[str]:
    """The forms ``value`` is commonly sent or echoed in, other than raw."""
    raw = value.encode()
    # Everything encoded, a path, JavaScript's encodeURIComponent, a form.
    percent = {quote(value, safe=safe) for safe in ("", "/", "!'()*", _PATH_SAFE)}
    percent.add(quote_plus(value))
    escaped = {json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}
    escaped |= {form.replace("/", "\\/") for form in escaped}
    # JSON inside a JSON string, as when a tool result quotes a response body.
    escaped |= {json.dumps(form, ensure_ascii=False)[1:-1] for form in escaped}
    markup = html.escape(value, quote=True)
    forms = {
        *percent,
        *(_lower_hex(form) for form in percent),
        *escaped,
        markup,
        markup.replace("&#x27;", "&#39;"),
        html.escape(value, quote=False),
        base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        *_base64_cores(raw),
    }
    if username:
        forms.add(base64.b64encode(f"{username}:{value}".encode()).decode())
    # Unsalted digests: apps leak them in tokens and API responses, and a weak
    # password is recovered from one in seconds, so they count as the secret.
    # Salted, keyed or mixed-case forms are not covered.
    for algorithm in _DIGESTS:
        digest = hashlib.new(algorithm, raw, usedforsecurity=False).hexdigest()
        forms.update((digest, digest.upper()))
    return forms - {value, ""}


_AUTH_SCHEME_RE = re.compile(r"(basic|bearer|token|jwt|api-?key)\s+(\S+)", re.IGNORECASE)
_COOKIE_PAIR_RE = re.compile(r"\s*([^\s=;]+)=([^;]+)")
_COOKIE_ATTRIBUTES = {"expires", "path", "domain", "max-age", "samesite", "priority"}
_MIN_COOKIE_PART = 12


def _inner_secrets(value: str) -> set[str]:
    """Secrets inside a stored header value: ``Bearer <token>``, a cookie string.

    Apps echo the token or the session id on its own. Short or plain-word cookie
    values ("dark", "accepted") are left out: masking them would hit ordinary text.
    """
    parts: set[str] = set()
    scheme = _AUTH_SCHEME_RE.fullmatch(value.strip())
    if scheme:
        parts.add(scheme.group(2))
        if scheme.group(1).lower() == "basic":
            try:
                decoded = base64.b64decode(scheme.group(2), validate=True).decode()
            except (binascii.Error, UnicodeDecodeError):
                decoded = ""
            parts.add(decoded.partition(":")[2])
    flags = {"", "secure", "httponly", "partitioned"}
    pairs = [
        _COOKIE_PAIR_RE.fullmatch(pair)
        for pair in value.split(";")
        if pair.strip().lower() not in flags
    ]
    if pairs and all(pairs):
        for pair in pairs:
            if pair is None or pair.group(1).lower() in _COOKIE_ATTRIBUTES:
                continue
            part = pair.group(2).strip()
            if len(part) >= _MIN_COOKIE_PART and re.search(r"\d", part):
                parts.add(part)
    return {part for part in parts if len(part) >= MIN_SECRET_CHARS and part != value}


# -- encoding a value for the place it is put -------------------------------------

_BODY_FORM_START_RE = re.compile(r"[^\s=&<>{}\[\]\"]+=")


def _json_text(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)[1:-1]


def _is_parameter_value(text: str, position: int) -> bool:
    """Whether ``position`` in a query or form text is after a parameter's ``=``."""
    return "=" in text[text.rfind("&", 0, position) + 1 : position]


def _body_kind(headers: dict[str, str], body: str) -> str:
    """ "json", "form", "xml" or "raw", by Content-Type, else by the look of the body."""
    declared = next((v.lower() for k, v in headers.items() if k.lower() == "content-type"), "")
    for marker, kind in (("json", "json"), ("form-urlencoded", "form"), ("xml", "xml")):
        if marker in declared:
            return kind
    start = body.lstrip()
    if declared:
        return "raw"
    if start.startswith(('{"', "[")) or re.match(r"\{\s+\"", start):
        return "json"
    if start.startswith("<?xml"):
        return "xml"
    return "form" if _BODY_FORM_START_RE.match(start) else "raw"


_INLINE_IMAGE_RE = re.compile(r"data:image/(?!svg)[\w.+-]+;base64,[A-Za-z0-9+/=_-]*\s*")


def is_inline_image(text: str) -> bool:
    """Whether ``text`` is nothing but a base64 bitmap: pixels, no text to scan."""
    return text.startswith("data:image/") and _INLINE_IMAGE_RE.fullmatch(text) is not None


_MAX_CLEAN_TEXTS = 50_000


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
    # Every form to mask, longest first, with its replacement; None when stale.
    _forms: dict[str, str] | None = None
    # Digests of texts that hold none of ``_forms``: the conversation history is
    # scrubbed again on every model request, so each text is searched only once.
    _clean: set[bytes] = field(default_factory=set[bytes])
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
            self._forms = None
        return maskable

    def register_found(
        self, kind: str, value: str, description: str, *, limit: int
    ) -> tuple[str | None, bool]:
        """Store a secret found in the target as ``found.<kind>.<fingerprint>``.

        Returns ``(name, is_new)``; the same value always gets the same name, also
        in a resumed scan, where a counter could name another secret.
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
            digest = hashlib.sha256(value.encode()).hexdigest()
            length = 8
            while (name := f"found.{kind}.{digest[:length]}") in self._values:
                length += 8
            # One lock hold: a concurrent caller never sees the name before
            # the value is masked.
            self._values[name] = value
            self._forms = None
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

    def forget(self, names: Iterable[str]) -> None:
        """Drop values, for example of an account that was renamed before the scan began."""
        with self._lock:
            for name in names:
                self._values.pop(name, None)
                self._usernames.pop(name, None)
                self._totp_seeds.pop(name.removesuffix(".totp_seed"), None)
            self._forms = None

    def snapshot(self) -> tuple[dict[str, Any], ...]:
        """Everything it holds, for :meth:`restore` after an attempt that failed."""
        with self._lock:
            return tuple(dict(held) for held in (self._values, self._totp_seeds, self._usernames))

    def restore(self, snapshot: tuple[dict[str, Any], ...]) -> None:
        with self._lock:
            held = (self._values, self._totp_seeds, self._usernames)
            for current, before in zip(held, snapshot, strict=True):
                current.clear()
                current.update(before)
            self._forms = None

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
            self._forms = None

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
        hint = ""
        if name.startswith("found."):
            hint = " Found secrets are kept in memory only: read the source again to store it."
        return (
            f"{{{{{kind}:{name}}}}} is not a stored secret.{hint} Available: "
            f"{', '.join(known) or 'none'}"
        )

    def substitute(self, text: str) -> str:
        """``text`` with every placeholder replaced by its value; raises on an unknown one."""
        if "{{" not in text:
            return text
        return PLACEHOLDER_RE.sub(lambda m: self.resolve(m.group(1), m.group(2)), text)

    def _fill(self, text: str, encode: Callable[[str, re.Match[str]], str]) -> str:
        return PLACEHOLDER_RE.sub(lambda m: encode(self.resolve(m.group(1), m.group(2)), m), text)

    def substitute_typed(self, text: str) -> str:
        """``text`` for a running program's input, such as a password prompt, unquoted.

        The program may be a shell. A value found in the target was chosen by others,
        so it is only typed when it cannot be a command.
        """
        for match in PLACEHOLDER_RE.finditer(text):
            value = self.resolve(match.group(1), match.group(2))
            if match.group(2).startswith("found.") and not _PLAIN_VALUE.fullmatch(value):
                raise UnknownPlaceholderError(
                    f"{match.group(0)} was found in the target and holds special characters, "
                    "which a shell would run; use it in exec_command instead"
                )
        return self.substitute(text)

    def substitute_request(
        self, url: str, headers: dict[str, str], body: str
    ) -> tuple[str, dict[str, str], str]:
        """An HTTP request's URL, header values and body with placeholders replaced.

        A value is encoded for the place it stands in (query, form, JSON, XML), so
        a password such as ``a&b"c`` arrives as it is and cannot change the request.
        """
        return (
            self._fill_url(url),
            {name: self._fill_header(name, value) for name, value in headers.items()},
            self._fill_body(headers, body),
        )

    def _fill_url(self, url: str) -> str:
        if "{{" not in url or PLACEHOLDER_RE.fullmatch(url):
            return self.substitute(url)
        query_start = url.find("?")
        query_start = len(url) if query_start < 0 else query_start
        host_start = url.find("://") + 3 if "://" in url else 0
        path_start = url.find("/", host_start)
        path_start = query_start if path_start < 0 else min(path_start, query_start)

        def encode(value: str, match: re.Match[str]) -> str:
            at = match.start()
            if at >= query_start:
                return quote(value, safe="") if _is_parameter_value(url, at) else value
            if at >= path_start:
                return quote(value, safe=_PATH_SAFE)
            # Before an "@" it is a user name or password; else it is the host.
            if "@" in url[match.end() : path_start]:
                return quote(value, safe="")
            if at > 0 and (re.search(r"[\s@/\\?#]", value) or re.match(r"[\w-]", url[at - 1])):
                raise UnknownPlaceholderError(
                    f"{match.group(0)} is no host name, it would send the request elsewhere"
                )
            return value

        return self._fill(url, encode)

    def _fill_header(self, name: str, text: str) -> str:
        value = self.substitute(text)
        if value != text and re.search(r"[\r\n]", value):
            raise UnknownPlaceholderError(
                f"a secret with line breaks cannot be sent in the {name} header"
            )
        return value

    def _fill_body(self, headers: dict[str, str], body: str) -> str:
        if "{{" not in body or PLACEHOLDER_RE.fullmatch(body.strip()):
            return self.substitute(body)
        kind = _body_kind(headers, body)

        def encode(value: str, match: re.Match[str]) -> str:
            if kind == "json":
                # A string inside a string, as in {"query": "login(p: \\"...\\")"}.
                nested = body[: match.start()].endswith('\\"')
                return _json_text(_json_text(value)) if nested else _json_text(value)
            if kind == "xml":
                return html.escape(value, quote=True)
            if kind == "form" and _is_parameter_value(body, match.start()):
                return quote_plus(value)
            return value

        return self._fill(body, encode)

    def substitute_shell(self, command: str) -> str:
        """``command`` with placeholders replaced so the shell sees each value verbatim.

        A value of harmless characters is inserted as it is, wherever it stands.
        Any other value is filled in where it can only be data: as a variable's
        value or an argument of a known tool. There it becomes a single-quoted
        word, or stays as is inside quotes it cannot end or change. Elsewhere the
        call fails and says how to pass it. Nothing is ever evaluated, and such a
        value is not filled in inside a comment.
        """
        if not PLACEHOLDER_RE.search(command):
            return command
        spots = _scan_shell(command)
        return PLACEHOLDER_RE.sub(lambda m: self._shell_value(command, m, spots), command)

    def _shell_value(self, command: str, match: re.Match[str], spots: dict[int, _ShellSpot]) -> str:
        value = self.resolve(match.group(1), match.group(2))
        name, before = match.group(0), command[: match.start()]
        if before.endswith("\\"):
            raise UnknownPlaceholderError(f"{name} cannot be used after a backslash")
        spot = spots.get(match.start())
        problem = _encoding_problem(spot.word, value) if spot else None
        if problem:
            raise UnknownPlaceholderError(f"{name} {problem}")
        if _PLAIN_VALUE.fullmatch(value):
            return value
        if spot is None:
            raise UnknownPlaceholderError(
                f"{name} holds special characters and stands in or after a heredoc (<<), "
                "backticks, $'...' or quoting that cannot be followed. "
                + _AS_VARIABLE.format(name=name)
            )
        if spot.state == "comment":
            return name
        if not _is_only_data(spot):
            raise UnknownPlaceholderError(
                f"{name} holds special characters, and this command could read them as code. "
                + _AS_VARIABLE.format(name=name)
            )
        if spot.state == "none":
            return shlex.quote(value)
        if _fits_quotes(spot.state, value):
            return value
        raise UnknownPlaceholderError(
            f"{name} holds characters that cannot go inside "
            f"{spot.state} quotes; put the placeholder outside any quotes"
        )

    # -- masking -----------------------------------------------------------------

    def _current_forms(self) -> tuple[dict[str, str], set[bytes]]:
        """Each form to mask with its replacement, and the texts known to hold none."""
        with self._lock:
            if self._forms is None:
                found: dict[str, str] = {}
                maskable = {n: v for n, v in self._values.items() if len(v) >= MIN_SECRET_CHARS}
                for name, value in maskable.items():
                    marker = f"[masked:{name}]"
                    for part in _inner_secrets(value):
                        for form in (part, *_encodings(part, "")):
                            found.setdefault(form, marker)
                    for form in _encodings(value, self._usernames.get(name, "")):
                        found.setdefault(form, marker)
                for name, value in maskable.items():
                    found[value] = f"{{{{secret:{name}}}}}"
                self._forms = {form: found[form] for form in sorted(found, key=len, reverse=True)}
                # A new set: a caller still holding the old one cannot mark a text
                # clean that the new forms would match.
                self._clean = set()
            return self._forms, self._clean

    def mask(self, text: str, *, count_as: str = "") -> str:
        """``text`` with every stored value (and its usual encodings) masked.

        ``count_as`` names the place masking happened; a non-empty value
        counts each distinct leak (a stored value in a given text) once, for
        the egress backstop where a hit means an earlier layer missed it.
        """
        forms, clean = self._current_forms()
        if not forms or not text:
            return text
        digest = hashlib.sha1(text.encode("utf-8", "surrogatepass"), usedforsecurity=False).digest()
        if digest in clean:
            return text
        # Plain substring searches are much faster than one pattern of thousands of
        # alternatives; the pattern then holds only the few forms that occur.
        present = [] if is_inline_image(text) else [form for form in forms if form in text]
        if not present:
            if len(clean) >= _MAX_CLEAN_TEXTS:
                clean.clear()
            clean.add(digest)
            return text

        def replace(match: re.Match[str]) -> str:
            masked = forms[match.group(0)]
            if count_as:
                key = (count_as, digest.hex()[:16], masked)
                with self._lock:
                    if key not in self._counted:
                        self._counted.add(key)
                        self.hits[count_as] = self.hits.get(count_as, 0) + 1
            return masked

        return re.sub("|".join(re.escape(form) for form in present), replace, text)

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


# -- where a placeholder stands in a shell command ----------------------------------

_AS_VARIABLE = (
    "Set it as a variable at the start of the command and use that: "
    'V={name}; curl -u "me:$V" ... ; for an inner shell or a script: '
    "V={name} bash -c '... \"$V\"' or V={name} python3 - <<'EOF' with os.environ[\"V\"]; "
    "over ssh: on standard input"
)

# Characters no shell, and no interpreter, gives a meaning that could run something.
_PLAIN_VALUE = re.compile(r"[A-Za-z0-9_@%+=:,./-]+")

_WORD = r"(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|\\.|[^\s\"'\\])*"
# What may stand before the name of a simple command: keywords, assignments, wrappers.
_COMMAND_START = re.compile(
    r"\s*(?:(?:do|then|else|if|elif|while|until|!|\{|time|nohup|sudo|env|proxychains4?(?:\s+-q)?"
    r"|timeout(?:\s+-\S+)*\s+[\d.]+[smh]?|[A-Za-z_]\w*=" + _WORD + r")\s+)*"
)
_ASSIGNMENTS = re.compile(r"\s*(?:(?:export|env|do|then|\{|[A-Za-z_]\w*=" + _WORD + r")\s+)*")
_ASSIGNED_NAME = re.compile(r"[A-Za-z_]\w*=[\"']?")

# Tools known to treat their arguments as data. A list of what is dangerous would never
# be complete (shells, interpreters, pipes into them, ...), so anything else has to take
# the value from a variable. These may have it inside a longer text, such as a header.
_TEXT_TOOLS = r"curl|wget|https?|xh|ffuf|gobuster|feroxbuster|sqlmap|nuclei|httpx|wfuzz|dalfox"
# These only as a word of its own, or right after an option or a URL.
_ARGUMENT_TOOLS = (
    r"nxc|netexec|crackmapexec|cme|hydra|medusa|ncrack|smbclient|smbmap|rpcclient|ldapsearch"
    r"|evil-winrm|kinit|impacket-[\w-]+|jq|mysql|mariadb|mysqldump|psql|mongosh|redis-cli"
    r"|[\w.-]+\.py|python[\d.]*(?:\s+-[uIBE]+)*\s+(?:[\w.~/-]+\.py|-m\s+impacket\.[\w.]+)"
)
_TAKES_TEXT = re.compile(rf"(?:{_TEXT_TOOLS})\s")
_TAKES_ARGUMENT = re.compile(rf"(?:{_ARGUMENT_TOOLS})\s|sshpass\s+(?:-\w+\s+)*$")


@dataclass(frozen=True)
class _ShellSpot:
    """Where a placeholder stands."""

    state: str  # "none", "single", "double" or "comment"
    command: str  # the words of its simple command that precede its own word
    word: str  # the part of its word that precedes it


def _is_only_data(spot: _ShellSpot) -> bool:
    """Whether the value at ``spot`` can only be read as data, never as code."""
    command = spot.command.replace("\\\n", " ")
    if _ASSIGNED_NAME.fullmatch(spot.word) and _ASSIGNMENTS.fullmatch(command):
        return True  # V={{secret:x}}: the way to hand a value to anything else
    start = _COMMAND_START.match(command)
    command = command[start.end() :] if start else command
    command = re.sub(r"^[\w.~/-]*/", "", command)  # /usr/bin/curl
    if "--eval" in command + spot.word:
        return False  # sqlmap and mongosh run it
    if _TAKES_TEXT.match(command):
        return True
    return _TAKES_ARGUMENT.match(command) is not None and not re.search(r"\s", spot.word)


_URL_ENCODE_HINT = (
    "holds characters that need URL encoding here, the server would read another value: use "
    "curl --data-urlencode name={{secret:...}} (with -G for a query), or repeat_request, "
    "which encodes it"
)


def _encoding_problem(word: str, value: str) -> str | None:
    """Why ``value`` would arrive changed in the URL, form or JSON text ``word`` begins."""
    text = word.lstrip("\"'")
    if text.startswith(('{"', '[{"', '{\\"')) and set(value) & set('"\\\r\n\t'):
        return (
            "holds characters that need JSON escaping here: build the body with "
            "jq -n --arg p {{secret:...}} '{password: $p}', or use repeat_request, which escapes it"
        )
    is_url = re.match(r"https?://[^?]*\?", text) is not None
    is_form = re.match(r"[\w.\[\]%-]+=[^&]*&", text) is not None
    if (is_url or is_form) and _is_parameter_value(text, len(text)) and set(value) & set("&+%#"):
        return _URL_ENCODE_HINT
    return None


def _fits_quotes(state: str, value: str) -> bool:
    """Whether ``value`` can sit inside this kind of quotes without changing them."""
    if state == "single":
        return "'" not in value
    return not set(value) & set('"$`\\!')


@dataclass
class _ShellFrame:
    """One level of the command: the top, or a ``$( )`` or ``( )``."""

    command_start: int
    word_start: int
    state: str = "none"


class _ShellScanner:
    """Follows the quoting of a command, one character at a time."""

    _QUOTE_ENDS: ClassVar[dict[str, str]] = {"single": "'", "double": '"', "comment": "\n"}

    def __init__(self, command: str) -> None:
        self.command = command
        self.frames = [_ShellFrame(0, 0)]
        self.lost = False  # met a construct that is not followed
        self._last_case = max((m.start() for m in re.finditer(r"\bcase\s", command)), default=-1)
        self._escaped = False
        self._dollar = False  # the previous character is a "$" that starts an expansion

    def spot(self, index: int) -> _ShellSpot:
        frame = self.frames[-1]
        return _ShellSpot(
            frame.state,
            self.command[frame.command_start : frame.word_start],
            self.command[frame.word_start : index],
        )

    def feed(self, char: str, index: int) -> None:
        frame = self.frames[-1]
        after_dollar, self._dollar = self._dollar, False
        if self._escaped:
            self._escaped = False
        elif frame.state in {"single", "comment"}:
            self._close(frame, char, index)
        elif char == "\\":
            self._escaped = True
            self.lost = self.lost or after_dollar  # "$", line continuation, "("
        elif char == "$":
            self._dollar = not after_dollar  # "$$" is the process id
        elif (
            char == "`"
            or (after_dollar and char == "[")
            or (char == "{" and after_dollar and self._quotes_in_braces(index))
        ):
            self.lost = True
        elif char == "(" and (frame.state == "none" or after_dollar):
            # Arithmetic evaluates what it holds, and the ")" of a case pattern looks
            # like the end of the substitution.
            arithmetic = self.command[index + 1 : index + 2] == "("
            self.lost = self.lost or arithmetic or self._last_case > index
            self.frames.append(_ShellFrame(index + 1, index + 1))
        elif frame.state == "double":
            self._close(frame, char, index)
        else:
            self._unquoted(frame, char, index, after_dollar=after_dollar)

    def _quotes_in_braces(self, index: int) -> bool:
        return re.match(r"\{\w+\}", self.command[index:]) is None

    def _close(self, frame: _ShellFrame, char: str, index: int) -> None:
        if char != self._QUOTE_ENDS[frame.state]:
            return
        if frame.state == "comment":
            frame.command_start = frame.word_start = index + 1
        frame.state = "none"

    def _unquoted(self, frame: _ShellFrame, char: str, index: int, *, after_dollar: bool) -> None:
        if char in "'\"":
            self.lost = self.lost or (char == "'" and after_dollar)  # $'...'
            frame.state = "single" if char == "'" else "double"
        elif char == "#" and index == frame.word_start:
            frame.state = "comment"
        elif char == ")" and len(self.frames) > 1:
            self.frames.pop()
        elif char == "<" and re.match(r"(?<!<)<<(?!<)", self.command[index : index + 3]):
            # A heredoc; "<<<" is an ordinary word.
            self.lost = self.lost or self.command[index - 1 : index] != "<"
        elif char in "|&" and self.command[index - 1 : index] in {"<", ">"}:
            pass  # ">|" and ">&" are redirections
        elif char in ";|&\n":
            frame.command_start = frame.word_start = index + 1
        elif char.isspace():
            frame.word_start = index + 1


def _scan_shell(command: str) -> dict[int, _ShellSpot]:
    """The spot of each placeholder, by position, as far as the quoting can be followed."""
    wanted = {match.start() for match in PLACEHOLDER_RE.finditer(command)}
    spots: dict[int, _ShellSpot] = {}
    scanner = _ShellScanner(command)
    for index, char in enumerate(command):
        if index in wanted and not scanner.lost:
            spots[index] = scanner.spot(index)
        scanner.feed(char, index)
    if len(scanner.frames) > 1 or scanner.frames[0].state in {"single", "double"}:
        # Unbalanced: the guess went wrong somewhere, maybe before a placeholder.
        return {} if not scanner.lost else spots
    return spots


def register_secret_specs(specs: list[str], vault: SecretVault | None = None) -> list[str]:
    """Register ``--secret`` values, ``NAME=env:VAR`` or ``NAME=file:PATH``; returns the specs.

    Only where a value comes from is accepted, never the value itself, so the
    command line, shell history and ``run.json`` (which keeps the specs for
    ``--resume``) never hold a secret. Raises ``ValueError`` with a user-facing
    message.
    """
    vault = get_vault() if vault is None else vault
    kept: list[str] = []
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
            path = Path(ref).expanduser().absolute()
            source = f"file:{path}"
            try:
                value = path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError) as error:
                raise ValueError(f"{name}: cannot read {path}: {error}") from error
        vault.register(name, value)
        kept.append(f"{name}={source}")
    return kept


_VAULT = SecretVault()


def get_vault() -> SecretVault:
    """The process-wide vault every tool and the model boundary share."""
    return _VAULT
