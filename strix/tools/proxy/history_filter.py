"""The language for searching recorded traffic, translated to SQL.

    host=shop.test status>=400 -ext=js (path:admin OR request:"api key")

A term is ``field``, operator, value. Terms next to each other must all match;
``OR``, ``-`` or ``NOT`` and parentheses do what they do in other search fields.
``field:*`` finds what has the field at all, and ``time>=-1h`` counts back from now.
Only the standard library is used, so the module also works inside the sandbox.

A search through whole requests and responses takes a while, and ``~`` runs
Python's ``re`` on text an attacker controls, which can take forever. Whoever
offers searches has to be able to kill the process doing them.
"""

from __future__ import annotations

import difflib
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from strix.tools.proxy.backend import ProxyError
from strix.tools.proxy.history_index import all_of, containing, one_of


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Callable


type SqlValue = str | int | float | bytes

_MAX_LENGTH = 4000
_MAX_DEPTH = 30
_MAX_TERMS = 200
_MAX_RAW_TERMS = 10  # each one reads every body again


class FilterError(ProxyError):
    """The filter cannot be read. The text tells an agent how to write it.

    ``code`` and ``suggestion``, a filter that works, are for programs.
    """

    def __init__(self, message: str, *, code: str = "syntax", suggestion: str = "") -> None:
        super().__init__(f"{message}. Try: {suggestion}" if suggestion else message)
        self.code = code
        self.suggestion = suggestion


@dataclass(frozen=True)
class Condition:
    """An SQL expression with one ``?`` per entry of ``values``.

    ``words`` is what the search index must hold for every entry that matches, as a
    question to it (see ``history_index.py``), or nothing when that cannot be said.
    """

    sql: str
    values: tuple[SqlValue, ...] = ()
    words: str = ""


@dataclass(frozen=True)
class _Field:
    column: str
    kind: str  # text, name (text without upper and lower case), raw, number, date, choice
    description: str
    choices: tuple[tuple[str, SqlValue], ...] = ()


_FIELDS = {
    "id": _Field("id", "number", "number of the entry"),
    "host": _Field("host", "name", "host name, without the port"),
    "port": _Field("port", "number", "port of the target"),
    "scheme": _Field("is_tls", "choice", "http or https", (("http", 0), ("https", 1))),
    "method": _Field("method", "name", "HTTP method"),
    "path": _Field("path", "text", "path of the URL, without the query"),
    "query": _Field("query", "text", "query of the URL, without the question mark"),
    "ext": _Field("ext", "name", "file extension in the path, without the dot"),
    "source": _Field(
        "source",
        "choice",
        "proxy for recorded traffic, replay for requests sent again",
        (("proxy", "proxy"), ("replay", "replay")),
    ),
    "protocol": _Field(
        "protocol",
        "choice",
        "http1, http2 or websocket; each WebSocket message is an entry of its own, in request "
        "if the client sent it, else in response",
        (("http1", "http1"), ("http2", "http2"), ("websocket", "websocket")),
    ),
    "time": _Field(
        "created_at",
        "date",
        "when the request was sent, as 2026-01-31T14:00:00Z or back from now as -30m, -24h or -7d",
    ),
    "request": _Field("request_raw", "raw", "the whole request, head and body"),
    "status": _Field("status", "number", "status code of the response"),
    "size": _Field("response_length", "number", "bytes of the response, head and body"),
    "duration": _Field("roundtrip_ms", "number", "milliseconds until the response began"),
    "response": _Field("response_raw", "raw", "the whole response, head and body"),
}
_OPERATORS = {
    "text": (":", "=", "!=", "~"),
    "name": (":", "=", "!=", "~"),
    "raw": (":", "~"),
    "number": ("=", ":", "!=", ">", ">=", "<", "<="),
    "date": ("=", "!=", ">", ">=", "<", "<="),
    "choice": ("=", ":", "!="),
}
_TYPES = {"name": "text", "raw": "text", "date": "time"}
# The columns whose text HistoryIndex takes in.
_INDEXED = {"host", "path", "query", "request_raw", "response_raw"}
_BACK_FROM_NOW = re.compile(r"-([0-9]{1,6})([smhdw])")
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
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
        raise FilterError(f"The filter is longer than {_MAX_LENGTH} characters", code="limit")
    try:
        text.encode()
    except UnicodeEncodeError as exc:
        raise FilterError("The filter contains characters that are not valid text") from exc
    if not text.strip():
        return Condition("1")
    return _Parser(text).parse()


def describe_fields() -> dict[str, dict[str, object]]:
    """Every field with its type, operators and meaning, for a tool's description."""
    return {
        name: {
            "type": _TYPES.get(field.kind, field.kind),
            "operators": list(_OPERATORS[field.kind]),
            "description": field.description,
        }
        for name, field in _FIELDS.items()
    }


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
        self._now = time.time()  # one moment for all terms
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
            raise FilterError(f"The filter has more than {_MAX_TERMS} terms", code="limit")
        found = _term(token, self._now)
        self._raw_terms += "_raw" in found.sql
        if self._raw_terms > _MAX_RAW_TERMS:
            raise FilterError(
                f"The filter searches requests and responses for more than {_MAX_RAW_TERMS} things",
                code="limit",
            )
        return found

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > _MAX_DEPTH:
            raise FilterError("The filter is nested too deeply", code="limit")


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
        (one_of if word == " OR " else all_of)(part.words for part in found),
    )


def _term(token: re.Match[str], now: float) -> Condition:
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
        return Condition(
            "(has_text(request_raw, ?) OR has_text(response_raw, ?))",
            (value, value),
            containing(value),
        )
    field = _FIELDS.get(name.lower())
    if field is None:
        close = difflib.get_close_matches(name.lower(), _FIELDS, n=1)
        raise FilterError(
            f'There is no field "{name}". Fields: {", ".join(_FIELDS)}. To search for this as '
            "text, put it into double quotes",
            code="unknown_field",
            suggestion=_working(close[0], (operator,), token) if close else "",
        )
    allowed = _OPERATORS[field.kind]
    if operator not in allowed:
        raise FilterError(
            f"{name} works with {' '.join(allowed)}, not with {operator}",
            code="invalid_operator",
            suggestion=_working(name, (":", "=", ">="), token),
        )
    if operator == ":" and token["plain"] == "*":
        return Condition(f"length({field.column}) > 0")
    positive = "=" if operator == "!=" else operator
    if field.kind == "date":
        if positive == "=" and _BACK_FROM_NOW.fullmatch(value):
            raise FilterError(
                f"{name}{operator}{value} would mean a single second",
                code="invalid_value",
                suggestion=f"{name}>={value}",
            )
        found = _date_term(name, field, positive, value, now)
    else:
        found = _COMPILERS[field.kind](name, field, positive, value)
    return _not(found) if operator == "!=" else found


def _working(name: str, operators: tuple[str, ...], token: re.Match[str]) -> str:
    """The first of these terms that can be read, or nothing."""
    written = token["plain"] or f'"{token["quoted"]}"'
    for operator in operators:
        if operator not in _OPERATORS[_FIELDS[name.lower()].kind] or len(written) > 200:
            continue
        # "Is not" must not turn into "contains".
        turned = token["operator"] == "!=" and operator != "!="
        term = f"{'-' if turned else ''}{name}{operator}{written}"
        try:
            compile_filter(term)
        except FilterError:
            continue
        return term
    return ""


def _text_term(_name: str, field: _Field, operator: str, value: str) -> Condition:
    if operator == "~":
        try:
            re.compile(value.encode() if field.kind == "raw" else value)
        except (re.error, OverflowError, RecursionError) as exc:
            raise FilterError(
                f"Invalid regular expression {value[:200]}: {exc}", code="invalid_value"
            ) from exc
        return Condition(f"has_match({field.column}, ?)", (value,))
    # An equal host has an index of its own in the history.
    indexed = field.column in _INDEXED and (operator, field.column) != ("=", "host")
    words = containing(value) if indexed else ""
    if operator == ":":
        return Condition(f"has_text({field.column}, ?)", (value,), words)
    same = " COLLATE NOCASE" if field.kind == "name" else ""
    return Condition(f"{field.column} = ?{same}", (value,), words)


def _number_term(name: str, field: _Field, operator: str, value: str) -> Condition:
    operator = "=" if operator == ":" else operator
    # 18 digits fit into SQLite's integers.
    if not re.fullmatch(r"[0-9]{1,18}", value):
        raise FilterError(f"{name} needs a whole number, not {value}", code="invalid_value")
    return Condition(f"{field.column} {operator} ?", (int(value),))


def _date_term(name: str, field: _Field, operator: str, value: str, now: float) -> Condition:
    if back := _BACK_FROM_NOW.fullmatch(value):
        moment = now - int(back[1]) * _SECONDS[back[2]]
    else:
        try:
            when = datetime.fromisoformat(value)
        except ValueError as exc:
            raise FilterError(
                f"{name} needs a time such as 2026-01-31T14:00:00Z, or -24h for a day ago",
                code="invalid_value",
            ) from exc
        moment = (when if when.tzinfo else when.replace(tzinfo=UTC)).timestamp()
    if operator == "=":  # the whole day, or the whole second: nobody writes fractions
        end = moment + (86400 if len(value) <= len("2026-01-31") else 1)
        return Condition(f"({field.column} >= ? AND {field.column} < ?)", (moment, end))
    return Condition(f"{field.column} {operator} ?", (moment,))


def _choice_term(name: str, field: _Field, _operator: str, value: str) -> Condition:
    for choice, stored in field.choices:
        if value.lower() == choice:
            return Condition(f"{field.column} = ?", (stored,))
    raise FilterError(
        f"{name} is one of: {', '.join(choice for choice, _ in field.choices)}",
        code="invalid_value",
    )


_COMPILERS: dict[str, Callable[[str, _Field, str, str], Condition]] = {
    "text": _text_term,
    "name": _text_term,
    "raw": _text_term,
    "number": _number_term,
    "choice": _choice_term,
}
