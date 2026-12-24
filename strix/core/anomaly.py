"""Differential anomaly probing: input points, fixed mutations, scoring. No I/O.

A captured request is replayed with one input changed at a time. The answer is
compared with a baseline of unchanged replays, and only differences the
baseline cannot explain count:

- high tier (worth a follow-up): a new 5xx, a database/template/parser error
  or stack trace that the baseline did not show, an evaluated template marker,
  a duplicated parameter whose *second* value is used, a value that comes back
  folded to a different string than was sent, a negative number accepted into
  a computed result;
- low tier (context only): verbose validation errors in a 4xx, a changed JSON
  shape, a new status below 400 (a success where the baseline was refused, a
  redirect).

A mutation answered with a 4xx is ordinary input validation and scores nothing
unless the body carries new error text. Every mutation value is fixed, so runs are
deterministic.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from strix.core.http_diff import CREDENTIAL_HEADER_RE, HttpResponse, leaf_values, parse_json


Location = Literal["query", "form", "json", "path"]
Family = Literal["syntax", "template", "type", "boundary", "structure", "encoding"]
FAMILIES: tuple[Family, ...] = ("syntax", "template", "type", "boundary", "structure", "encoding")

HIGH_SIGNALS = frozenset(
    {
        "server_error",
        "error_signature",
        "template_evaluated",
        "duplicate_last_wins",
        "normalized_echo",
        "negative_accepted",
    }
)
LOW_SIGNALS = frozenset({"verbose_validation", "shape_change", "status_change"})

# 7*191: a product that does not collide with prices, ids or "49".
EVAL_RESULT = "1337"
_EVAL_RE = re.compile(r"(?<!\d)1337(?!\d)")
TEMPLATE_PROBES = ("{{7*191}}", "${7*191}", "<%= 7*191 %>", "#{7*191}")
DUPLICATE_MARKER = "strixdup7531"
_LONG_STRING = "A" * 4096
_MIN_FOLDED_CHARS = 4

# Inputs whose names suggest they reach a query, a template, a file or a URL.
_INTERESTING_NAME_RE = re.compile(
    r"^(q|query|search|s|sort|order|filter|where|template|tpl|view|page|path|file|"
    r"name|url|uri|redirect|callback|lang|format|id|.*_id|.*Id)$",
    re.I,
)
_ID_SEGMENT_RE = re.compile(
    r"^(?:\d+|[0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.I,
)
_MAX_POINTS = 40
_MAX_LEAVES = 2000

_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(pattern, re.I))
    for kind, pattern in (
        (
            "database",
            r"SQL syntax|sqlite3?\.\w*Error|OperationalError|SQLSTATE\[|ORA-\d{5}|PG::\w+Error|"
            r"psycopg2|unterminated quoted string|Unclosed quotation mark|"
            r"near \"[^\"]*\": syntax error|MySqlException|SqlException|"
            r"quoted string not properly terminated|syntax error at or near|MongoServerError|"
            r"CastError: Cast to ObjectId",
        ),
        (
            "template",
            r"jinja2\.exceptions|TemplateSyntaxError|Liquid error|Twig[_\\]Error|freemarker\.|"
            r"org\.thymeleaf|Handlebars|VelocityException|ERB::|Smarty error",
        ),
        (
            "stack_trace",
            r"Traceback \(most recent call last\)|\bat [\w$.]+\([\w$]+\.java:\d+\)|"
            r"Exception in thread|System\.\w+Exception|NullPointerException|"
            r"Fatal error: [^\n]{1,300}? on line \d+|Stack trace:|"
            r"\bat [^\s()]{1,200}\.(?:js|ts):\d+:\d+\)",
        ),
        (
            "parser",
            r"XML parsing error|lxml\.etree|SAXParseException|XMLSyntaxError|"
            r"JSON\.parse|Unexpected token .* in JSON|JSONDecodeError",
        ),
    )
)


@dataclass(frozen=True)
class Point:
    location: Location
    name: str  # query/form key, JSON path ("$.a.b"), or path segment index
    value: Any
    # The JSON keys to the value: names may contain "." or "[", so never re-parse ``name``.
    keys: tuple[str | int, ...] = ()

    @property
    def label(self) -> str:
        if self.location == "path":
            return f"path[{self.name}]"
        return f"{self.location}:{self.name}"


@dataclass(frozen=True)
class Mutation:
    family: Family
    key: str
    value: Any = None
    omit: bool = False
    duplicate: bool = False


@dataclass(frozen=True)
class Variant:
    url: str
    body: str


@dataclass(frozen=True)
class Signal:
    name: str
    detail: str

    @property
    def high(self) -> bool:
        return self.name in HIGH_SIGNALS


# -- input points -------------------------------------------------------------


def _json_body(body: str) -> Any:
    stripped = body.strip()
    return parse_json(stripped) if stripped[:1] in "{[" else None


_FORM_BODY_RE = re.compile(r"^[\w.\[\]%+-]+=[^\s<>&=]*(?:&[\w.\[\]%+-]+=[^\s<>&=]*)*$")


def _is_form(headers: dict[str, str], body: str) -> bool:
    content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    if content_type:
        return "form-urlencoded" in content_type.lower()
    return bool(_FORM_BODY_RE.match(body.strip()))


def _json_leaves(data: Any) -> list[tuple[tuple[str | int, ...], Any]]:
    """Scalar leaves with the exact keys to reach them."""
    out: list[tuple[tuple[str | int, ...], Any]] = []
    stack: list[tuple[tuple[str | int, ...], Any]] = [((), data)]
    while stack and len(out) < _MAX_LEAVES:
        keys, value = stack.pop()
        if isinstance(value, dict):
            items = cast("dict[str, Any]", value)
            stack.extend(((*keys, str(k)), v) for k, v in items.items())
        elif isinstance(value, list):
            elements: list[Any] = value  # pyright: ignore[reportUnknownVariableType]
            stack.extend(((*keys, i), v) for i, v in enumerate(elements))
        elif keys:
            out.append((keys, value))
    return sorted(out, key=lambda leaf: [str(k) for k in leaf[0]])


def _json_path(keys: tuple[str | int, ...]) -> str:
    return "$" + "".join(f"[{k}]" if isinstance(k, int) else f".{k}" for k in keys)


def _leaf_name(point: Point) -> str:
    """The parameter's own name: the last JSON key, or the query/form name."""
    names = [k for k in point.keys if isinstance(k, str)]
    return names[-1] if names else point.name


def injection_points(
    url: str, headers: dict[str, str], body: str, only: set[str] | None = None
) -> list[Point]:
    """Inputs of a request, interesting ones first; credentials are never touched."""
    parts = urlsplit(url)
    points: list[Point] = [
        Point("query", name, value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    data = _json_body(body)
    if data is not None:
        points += [
            Point("json", _json_path(keys), value, keys) for keys, value in _json_leaves(data)
        ]
    elif _is_form(headers, body):
        points += [
            Point("form", name, value) for name, value in parse_qsl(body, keep_blank_values=True)
        ]
    for index, segment in enumerate(parts.path.split("/")):
        if _ID_SEGMENT_RE.match(segment):
            points.append(Point("path", str(index), segment))

    seen: set[tuple[str, str]] = set()
    unique: list[Point] = []
    for point in points:
        leaf = _leaf_name(point)
        names = [str(k) for k in point.keys if isinstance(k, str)] or [point.name]
        if (point.location, point.name) in seen or any(
            CREDENTIAL_HEADER_RE.search(n) for n in names
        ):
            continue
        if only is not None and not {leaf, point.name, point.label} & only:
            continue
        seen.add((point.location, point.name))
        unique.append(point)

    def rank(point: Point) -> int:
        if point.location != "path" and _INTERESTING_NAME_RE.match(_leaf_name(point)):
            return 0
        return 1 if point.location == "path" else 2

    return sorted(unique, key=rank)[:_MAX_POINTS]


# -- mutations ------------------------------------------------------------------


def _fullwidth(text: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)


def mutations(point: Point, families: set[Family] | None = None) -> list[Mutation]:
    """Fixed mutations for one point, the highest-yield first."""
    value = point.value
    text = "" if value is None else str(value)
    numeric = isinstance(value, int | float) and not isinstance(value, bool)
    numeric = numeric or (point.location != "json" and text.lstrip("-").isdigit())
    out: list[Mutation] = [
        Mutation("syntax", "quote", f"{text}'"),
        Mutation("template", "template_curly", TEMPLATE_PROBES[0]),
        Mutation("type", "type_flip", "text" if numeric else 0),
    ]
    if point.location in {"query", "form"}:
        out.append(Mutation("structure", "duplicate", DUPLICATE_MARKER, duplicate=True))
    out += [
        Mutation("syntax", "double_quote", f'{text}"'),
        Mutation("syntax", "backslash", f"{text}\\"),
        Mutation("syntax", "close_paren", f"{text})"),
        Mutation("template", "template_dollar", TEMPLATE_PROBES[1]),
        Mutation("template", "template_erb", TEMPLATE_PROBES[2]),
        Mutation("template", "template_hash", TEMPLATE_PROBES[3]),
        Mutation("boundary", "negative", -1),
        Mutation("boundary", "zero", 0),
        Mutation("boundary", "int32_overflow", 2147483648),
        Mutation("boundary", "long_string", _LONG_STRING),
    ]
    if point.location == "json":
        out += [
            Mutation("type", "array", [value]),
            Mutation("type", "object", {"value": value}),
            Mutation("type", "null", None),
            Mutation("type", "bool", value=True),
        ]
    if point.location != "path":
        out.append(Mutation("structure", "omit", omit=True))
    if text and _fullwidth(text) != text:
        out.append(Mutation("encoding", "fullwidth", _fullwidth(text)))
    out.append(Mutation("encoding", "null_byte", f"{text}\x00"))
    if point.location == "path":
        # A path id that is not a number or is negative just 404s or 400s.
        out = [m for m in out if m.key not in {"negative", "zero", "long_string", "type_flip"}]
    return [
        m
        for m in out
        if (families is None or m.family in families)
        and (m.omit or m.duplicate or m.value != value or type(m.value) is not type(value))
    ]


def _set_json(data: Any, keys: tuple[str | int, ...], mutation: Mutation) -> Any:
    if not keys:
        raise ValueError("a JSON point needs keys")
    root = json.loads(json.dumps(data))
    node: Any = root
    for key in keys[:-1]:
        node = node[key]
    last = keys[-1]
    if mutation.omit:
        if isinstance(node, dict):
            parent = cast("dict[str, Any]", node)
            parent.pop(str(last), None)
        elif isinstance(node, list):
            items: list[Any] = node  # pyright: ignore[reportUnknownVariableType]
            items.pop(int(last))
    else:
        node[last] = mutation.value
    return root


def _apply_pairs(
    pairs: list[tuple[str, str]], point: Point, mutation: Mutation
) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    done = False
    for name, value in pairs:
        if name == point.name and not done:
            done = True
            if mutation.omit:
                continue
            if mutation.duplicate:
                out += [(name, value), (name, str(mutation.value))]
                continue
            out.append((name, "" if mutation.value is None else str(mutation.value)))
        else:
            out.append((name, value))
    return out


def apply(url: str, body: str, point: Point, mutation: Mutation) -> Variant:
    """The request URL and body with ``mutation`` applied at ``point``."""
    parts = urlsplit(url)
    if point.location == "query":
        pairs = _apply_pairs(parse_qsl(parts.query, keep_blank_values=True), point, mutation)
        return Variant(
            urlunsplit(parts._replace(query=urlencode(pairs, errors="surrogateescape"))), body
        )
    if point.location == "form":
        pairs = _apply_pairs(parse_qsl(body, keep_blank_values=True), point, mutation)
        return Variant(url, urlencode(pairs, errors="surrogateescape"))
    if point.location == "json":
        mutated = _set_json(_json_body(body), point.keys, mutation)
        return Variant(url, json.dumps(mutated))
    segments = parts.path.split("/")
    segments[int(point.name)] = quote(str(mutation.value), safe="")
    return Variant(urlunsplit(parts._replace(path="/".join(segments))), body)


# -- scoring ----------------------------------------------------------------------


def error_signatures(text: str) -> set[str]:
    return {kind for kind, pattern in _SIGNATURES if pattern.search(text)}


_SCANNED_CHARS = 64 * 1024


def _readable(response: HttpResponse) -> str:
    """The body plus its decoded JSON strings (so escaped quotes match), capped."""
    strings = [v for v in leaf_values(parse_json(response.body)).values() if isinstance(v, str)]
    return "\n".join([response.body, *strings])[: 2 * _SCANNED_CHARS]


def _shape(response: HttpResponse) -> frozenset[str] | None:
    data = parse_json(response.body)
    if data is None:
        return None
    return frozenset(re.sub(r"\[\d+\]", "[]", path) for path in leaf_values(data))


@dataclass(frozen=True)
class Baseline:
    statuses: frozenset[int]
    signatures: frozenset[str]
    shapes: frozenset[frozenset[str] | None]
    body: str
    numbers: dict[str, float]

    @classmethod
    def of(cls, responses: list[HttpResponse]) -> Baseline:
        first = responses[0]
        numbers = {
            path: float(value)
            for path, value in leaf_values(parse_json(first.body)).items()
            if isinstance(value, int | float) and not isinstance(value, bool)
        }
        return cls(
            statuses=frozenset(r.status for r in responses),
            signatures=frozenset(s for r in responses for s in error_signatures(_readable(r))),
            shapes=frozenset(_shape(r) for r in responses),
            body=first.body,
            numbers=numbers,
        )


def _logic_signals(baseline: Baseline, point: Point, mutation: Mutation, body: str) -> list[Signal]:
    """Signals a successful (2xx) answer to a structure, encoding or boundary change gives."""
    original = "" if point.value is None else str(point.value)
    if (
        mutation.duplicate
        and original
        and DUPLICATE_MARKER in body
        and DUPLICATE_MARKER not in baseline.body
        and original not in body
    ):
        return [
            Signal(
                "duplicate_last_wins",
                f"with {point.name} sent twice, the second value is the one used",
            )
        ]
    if mutation.key == "fullwidth":
        sent = str(mutation.value)
        folded = unicodedata.normalize("NFKC", sent)
        if (
            sent not in body
            and folded != sent
            and len(folded) >= _MIN_FOLDED_CHARS
            and folded in body
            and folded not in baseline.body
        ):
            return [Signal("normalized_echo", f"sent {sent!r}, the response holds {folded!r}")]
    if mutation.key == "negative":
        data = leaf_values(parse_json(body))
        flipped = sorted(
            path
            for path, base in baseline.numbers.items()
            if base >= 0
            and not path.endswith(f".{_leaf_name(point)}")  # the input echoed back
            and isinstance(data.get(path), int | float)
            and not isinstance(data.get(path), bool)
            and data[path] < 0
        )
        if flipped:
            went = ", ".join(flipped[:3])
            return [Signal("negative_accepted", f"-1 accepted; {went} went negative")]
    return []


def score(
    baseline: Baseline, point: Point, mutation: Mutation, response: HttpResponse
) -> list[Signal]:
    """What in ``response`` the baseline cannot explain."""
    signals: list[Signal] = []
    status = response.status
    new_signatures = error_signatures(_readable(response)) - baseline.signatures

    if status >= 500 and not any(s >= 500 for s in baseline.statuses):
        signals.append(Signal("server_error", f"{status} (baseline {sorted(baseline.statuses)})"))
    if new_signatures:
        kinds = ", ".join(sorted(new_signatures))
        if 400 <= status < 500 and not new_signatures & {"database", "template"}:
            signals.append(Signal("verbose_validation", f"{status} leaks {kinds} text"))
        else:
            signals.append(Signal("error_signature", f"{kinds} error text in a {status}"))
    if (
        mutation.family == "template"
        and _EVAL_RE.search(response.body)
        and not _EVAL_RE.search(baseline.body)
        and str(mutation.value) not in response.body
    ):
        signals.append(Signal("template_evaluated", f"{mutation.value} came back as {EVAL_RESULT}"))

    if 200 <= status < 300:
        signals += _logic_signals(baseline, point, mutation, response.body)
        shape = _shape(response)
        base_ok = any(200 <= s < 300 for s in baseline.statuses)
        if base_ok and shape is not None and shape not in baseline.shapes and not signals:
            signals.append(Signal("shape_change", "JSON keys differ from every baseline reply"))

    # A 4xx/5xx after a mutation is validation or covered above; a new status
    # below 400 (200 where the baseline was refused, a redirect) is not.
    if not signals and status < 400 and status not in baseline.statuses:
        signals.append(Signal("status_change", f"{status} (baseline {sorted(baseline.statuses)})"))
    return signals
