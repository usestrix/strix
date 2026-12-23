"""The language for searching recorded traffic, translated to SQL.

    host=shop.test status>=400 -ext=js (path:admin OR request:"api key")

A term is ``field``, operator, value. Terms next to each other must all match;
``OR``, ``-`` or ``NOT`` and parentheses do what they do in other search fields.
Only the standard library is used, so the module also works inside the sandbox.

A search through whole requests and responses takes a while, and ``~`` runs
Python's ``re`` on text an attacker controls, which can take forever. Whoever
offers searches has to be able to kill the process doing them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from strix.tools.proxy.backend import ProxyError


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Callable


type SqlValue = str | int | float | bytes

_MAX_LENGTH = 4000
_MAX_DEPTH = 30
_MAX_TERMS = 200
_MAX_RAW_TERMS = 10  # each one reads every body again


class FilterError(ProxyError):
    """The filter cannot be read. The text tells an agent how to write it."""


@dataclass(frozen=True)
class Condition:
    """An SQL expression with one ``?`` per entry of ``values``."""

    sql: str
    values: tuple[SqlValue, ...] = ()


@dataclass(frozen=True)
class _Field:
    column: str
    kind: str  # text, name (text without upper and lower case), raw, number, date, choice
    choices: tuple[tuple[str, SqlValue], ...] = ()


_FIELDS = {
    "id": _Field("id", "number"),
    "host": _Field("host", "name"),
    "port": _Field("port", "number"),
    "scheme": _Field("is_tls", "choice", (("http", 0), ("https", 1))),
    "method": _Field("method", "name"),
    "path": _Field("path", "text"),
    "query": _Field("query", "text"),
    "ext": _Field("ext", "name"),
    "source": _Field("source", "choice", (("proxy", "proxy"), ("replay", "replay"))),
    "time": _Field("created_at", "date"),
    "request": _Field("request_raw", "raw"),
    "status": _Field("status", "number"),
    "size": _Field("response_length", "number"),
    "duration": _Field("roundtrip_ms", "number"),
    "response": _Field("response_raw", "raw"),
}
_OPERATORS = {
    "text": (":", "=", "!=", "~"),
    "name": (":", "=", "!=", "~"),
    "raw": (":", "~"),
    "number": ("=", ":", "!=", ">", ">=", "<", "<="),
    "date": (">", ">=", "<", "<="),
    "choice": ("=", ":", "!="),
}
_TOKEN = re.compile(
    r"""\s*(?:
        (?P<open>\()
      | (?P<close>\))
      | (?P<minus>-)(?=[^\s-])
      | (?:(?P<field>[A-Za-z_][\w.]*)(?P<operator>>=|<=|!=|[:=~<>]))?
        (?:"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<plain>[^\s()"]+))
        (?=[\s)]|$)
    )""",
    re.VERBOSE | re.DOTALL,
)


_HALF_TERM = re.compile(r"[\w.]*[-!:=~<>]+")


def compile_filter(text: str) -> Condition:
    """The SQL condition for ``text`` on the ``exchanges`` table of the history."""
    if len(text) > _MAX_LENGTH:
        raise FilterError(f"The filter is longer than {_MAX_LENGTH} characters")
    try:
        text.encode()
    except UnicodeEncodeError as exc:
        raise FilterError("The filter contains characters that are not valid text") from exc
    if not text.strip():
        return Condition("1")
    return _Parser(text).parse()


def register_functions(connection: sqlite3.Connection) -> None:
    """Give ``connection`` the functions that a compiled filter calls."""
    connection.create_function("has_text", 2, _has_text, deterministic=True)
    connection.create_function("has_match", 2, _has_match, deterministic=True)


def _has_text(value: str | bytes | None, wanted: str | bytes) -> bool:
    if value is None:
        return False
    if isinstance(value, bytes):
        needle = wanted if isinstance(wanted, bytes) else wanted.encode()
        if needle.isascii():
            return needle.lower() in value.lower()
        value, wanted = value.decode(errors="replace"), needle.decode(errors="replace")
    return str(wanted).lower() in value.lower()


def _has_match(value: str | bytes | None, pattern: str) -> bool:
    if value is None:
        return False
    if isinstance(value, bytes):
        return re.search(pattern.encode(), value) is not None
    return re.search(pattern, value) is not None


class _Parser:
    def __init__(self, text: str) -> None:
        self._text = text.rstrip()
        self._at = 0
        self._terms = 0
        self._raw_terms = 0
        self._depth = 0

    def parse(self) -> Condition:
        found = self._alternatives()
        if self._at < len(self._text):
            raise FilterError('There is a ")" too many in the filter')
        return found

    def _peek(self) -> re.Match[str]:
        token = _TOKEN.match(self._text, self._at)
        if token is None:
            rest = self._text[self._at :].strip()[:40]
            raise FilterError(
                f"Cannot read the filter at: {rest}. Put a value with spaces, parentheses or "
                'quotes into double quotes, for example path~"^/api/(v1|v2)/"; inside, write '
                '\\" for a quote'
            )
        return token

    def _word(self) -> str:
        """AND, OR or NOT if that comes next, else nothing."""
        if self._at >= len(self._text):
            return ""
        token = self._peek()
        word = (token["plain"] or "").upper()
        return word if token["field"] is None and word in {"AND", "OR", "NOT"} else ""

    def _ends(self) -> bool:
        return self._at >= len(self._text) or self._peek()["close"] is not None

    def _alternatives(self) -> Condition:
        found = [self._all()]
        while self._word() == "OR":
            self._at = self._peek().end()
            found.append(self._all())
        return _join(" OR ", found)

    def _all(self) -> Condition:
        found = [self._one()]
        while not self._ends() and self._word() != "OR":
            if self._word() == "AND":
                self._at = self._peek().end()
            found.append(self._one())
        return _join(" AND ", found)

    def _one(self) -> Condition:
        if self._ends() or self._word() in {"AND", "OR"}:
            raise FilterError("The filter has a place where a term is missing")
        negated = self._word() == "NOT"
        token = self._peek()
        self._at = token.end()
        if negated or token["minus"]:
            self._enter()
            inner = self._one()
            self._depth -= 1
            return _not(inner)
        if token["open"]:
            self._enter()
            inner = self._alternatives()
            if self._at >= len(self._text):
                raise FilterError('The filter lacks a ")"')
            self._at = self._peek().end()
            self._depth -= 1
            return inner
        self._terms += 1
        if self._terms > _MAX_TERMS:
            raise FilterError(f"The filter has more than {_MAX_TERMS} terms")
        found = _term(token)
        self._raw_terms += "_raw" in found.sql
        if self._raw_terms > _MAX_RAW_TERMS:
            raise FilterError(
                f"The filter searches requests and responses for more than {_MAX_RAW_TERMS} things"
            )
        return found

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > _MAX_DEPTH:
            raise FilterError("The filter is nested too deeply")


def _not(inner: Condition) -> Condition:
    # Without ifnull a request that got no answer would match neither status=200
    # nor -status=200.
    return Condition(f"NOT ifnull({inner.sql}, 0)", inner.values)


def _join(word: str, found: list[Condition]) -> Condition:
    if len(found) == 1:
        return found[0]
    return Condition(
        "(" + word.join(part.sql for part in found) + ")",
        tuple(value for part in found for value in part.values),
    )


def _term(token: re.Match[str]) -> Condition:
    quoted = token["quoted"]
    # Only \" and \\ are escapes, so the backslashes of a regex can stay single.
    value = token["plain"] if quoted is None else re.sub(r'\\(["\\])', r"\1", quoted)
    name, operator = token["field"], token["operator"]
    if name is None:
        if not value:
            raise FilterError("The filter searches for an empty text")
        # Searching for "status" and ">" and "400" is never what was meant.
        if quoted is None and _HALF_TERM.fullmatch(value):
            raise FilterError(
                f"A term has no spaces around its operator and needs a value, as in status>=400: "
                f"{value}"
            )
        return Condition("(has_text(request_raw, ?) OR has_text(response_raw, ?))", (value, value))
    field = _FIELDS.get(name.lower())
    if field is None:
        raise FilterError(
            f'There is no field "{name}". Fields: {", ".join(_FIELDS)}. To search for this as '
            "text, put it into double quotes"
        )
    allowed = _OPERATORS[field.kind]
    if operator not in allowed:
        raise FilterError(f"{name} works with {' '.join(allowed)}, not with {operator}")
    if operator == "!=":
        return _not(_COMPILERS[field.kind](name, field, "=", value))
    return _COMPILERS[field.kind](name, field, operator, value)


def _text_term(_name: str, field: _Field, operator: str, value: str) -> Condition:
    if operator == "~":
        try:
            re.compile(value.encode() if field.kind == "raw" else value)
        except (re.error, OverflowError, RecursionError) as exc:
            raise FilterError(f"Invalid regular expression {value[:200]}: {exc}") from exc
        return Condition(f"has_match({field.column}, ?)", (value,))
    if operator == ":":
        return Condition(f"has_text({field.column}, ?)", (value,))
    same = " COLLATE NOCASE" if field.kind == "name" else ""
    return Condition(f"{field.column} = ?{same}", (value,))


def _number_term(name: str, field: _Field, operator: str, value: str) -> Condition:
    operator = "=" if operator == ":" else operator
    # 18 digits fit into SQLite's integers.
    if not re.fullmatch(r"[0-9]{1,18}", value):
        raise FilterError(f"{name} needs a whole number, not {value}")
    return Condition(f"{field.column} {operator} ?", (int(value),))


def _date_term(name: str, field: _Field, operator: str, value: str) -> Condition:
    try:
        when = datetime.fromisoformat(value)
    except ValueError as exc:
        raise FilterError(f"{name} needs a time such as 2026-01-31T14:00:00Z") from exc
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return Condition(f"{field.column} {operator} ?", (when.timestamp(),))


def _choice_term(name: str, field: _Field, _operator: str, value: str) -> Condition:
    for choice, stored in field.choices:
        if value.lower() == choice:
            return Condition(f"{field.column} = ?", (stored,))
    raise FilterError(f"{name} is one of: {', '.join(choice for choice, _ in field.choices)}")


_COMPILERS: dict[str, Callable[[str, _Field, str, str], Condition]] = {
    "text": _text_term,
    "name": _text_term,
    "raw": _text_term,
    "number": _number_term,
    "date": _date_term,
    "choice": _choice_term,
}
