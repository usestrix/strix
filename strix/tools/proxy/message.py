"""Recorded HTTP messages as text, and requests changed without touching the rest.

A pentest has to know what it sends, so ``modified`` replaces only what it is told to:
every other line and byte stays as it was recorded. Text is decoded with
``surrogateescape``, which gives the same bytes back; ``printable`` is for showing it.

Only the standard library is used, so the module also works inside the sandbox. It knows
no secrets: a caller that has some says what to keep and what to mask.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any
from urllib.parse import quote_plus, unquote_plus, urlencode, urlsplit

from strix.tools.proxy.backend import ProxyError, Target


if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from strix.tools.proxy.backend import RequestInfo


MODIFICATIONS = ("url", "params", "headers", "body", "cookies")
_FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})
_HEAD_END = re.compile(r"\r?\n\r?\n")
_DEFAULT_PORTS = {"http": 80, "https": 443}
_RESPONSE_BODY_MAX_CHARS = 8192


def _decoded(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def _encoded(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def printable(text: str) -> str:
    """``text`` with a replacement character for each byte that is no text."""
    return _encoded(text).decode("utf-8", "replace")


def _header(line: str) -> tuple[str, str] | None:
    name, colon, value = line.partition(":")
    return (name.strip(), value.strip()) if colon else None


@dataclass(frozen=True)
class RequestText:
    """A request, taken apart so that it can be put together again byte for byte."""

    method: str
    path: str  # with the query
    version: str  # what follows the path, with the space before it
    lines: tuple[str, ...]  # of the headers, each with its line ending
    line_end: str
    body: str

    @property
    def headers(self) -> dict[str, str]:
        """Name and value; of a header that is there more than once, the last one."""
        return dict(filter(None, map(_header, self.lines)))

    @property
    def content(self) -> str:
        """The body without the framing of chunks."""
        encoding = next(
            (v for k, v in self.headers.items() if k.lower() == "transfer-encoding"), ""
        )
        return _unchunked(self.body) if "chunked" in encoding.lower() else self.body

    def encode(self) -> bytes:
        head = f"{self.method} {self.path}{self.version}"
        return _encoded(head + self.line_end + "".join(self.lines) + self.line_end + self.body)

    def with_headers(self, changes: dict[str, str]) -> RequestText:
        """Each header in ``changes`` once, in its old place if it was there already."""
        left = {name.lower(): (name, value) for name, value in changes.items()}
        wanted = set(left)
        lines: list[str] = []
        for line in self.lines:
            header = _header(line)
            key = header[0].lower() if header else ""
            if key not in wanted:
                lines.append(line)
            elif key in left:
                lines.append(self._line(*left.pop(key)))
        lines += [self._line(name, value) for name, value in left.values()]
        return replace(self, lines=tuple(lines))

    def without_headers(self, names: Iterable[str]) -> RequestText:
        gone = {name.lower() for name in names}
        kept = [line for line in self.lines if (_header(line) or ("", ""))[0].lower() not in gone]
        return replace(self, lines=tuple(kept))

    def _line(self, name: str, value: str) -> str:
        return f"{name}: {value}{self.line_end}"


def _unchunked(body: str) -> str:
    raw, out, at = _encoded(body), bytearray(), 0
    while at < len(raw):
        end = raw.find(b"\n", at)
        end = len(raw) if end < 0 else end
        try:
            size = int(raw[at:end].split(b";")[0].strip(), 16)
        except ValueError:
            return body  # not chunked after all
        if size <= 0:
            break
        out += raw[end + 1 : end + 1 + size]
        at = end + 1 + size
        at += raw[at : at + 1] == b"\r"
        at += raw[at : at + 1] == b"\n"
    return _decoded(bytes(out))


def parse_request(raw: bytes) -> RequestText:
    text = _decoded(raw)
    end = _HEAD_END.search(text)
    head, body = (text[: end.start()], text[end.end() :]) if end else (text, "")
    lines = re.findall(r"[^\n]*\n|[^\n]+$", head)
    if not lines:
        raise ProxyError("The recorded request is empty")
    line_end = "\r\n" if end is None or end[0].startswith("\r") else "\n"
    first = lines[0].rstrip("\r\n")
    method, _, rest = first.partition(" ")
    path, space, version = rest.rpartition(" ")
    if not space or not version.startswith("HTTP/"):
        path, version = rest, ""
    headers = lines[1:]
    if headers and not headers[-1].endswith("\n"):
        headers[-1] += line_end
    return RequestText(
        method, path, f" {version}" if version else "", tuple(headers), line_end, body
    )


def origin(info: RequestInfo | Target) -> str:
    """Where a request was sent, for example ``https://shop.test:8443``."""
    scheme = "https" if info.is_tls else "http"
    host = f"[{info.host}]" if ":" in info.host else info.host
    port = "" if info.port == _DEFAULT_PORTS[scheme] else f":{info.port}"
    return f"{scheme}://{host}{port}"


def address(info: RequestInfo | Target, path: str) -> str:
    """The URL of a recorded request. Its path never changes the host, like ``@other.test/``."""
    return origin(info) + (path if path.startswith("/") else f"/{path}")


@dataclass(frozen=True)
class Draft:
    """A changed request before it is sent. ``url`` and headers may hold placeholders."""

    url: str
    request: RequestText
    given: frozenset[str] = frozenset()  # headers that were asked for, in lower case

    @property
    def target(self) -> Target:
        return _target(self.url)

    def filled(self, url: str, headers: dict[str, str], body: str) -> Draft:
        """The same with the values that a secret vault has filled in."""
        request = self.request
        changed = {k: v for k, v in headers.items() if request.headers.get(k) != v}
        if changed:
            request = request.with_headers(changed)
        if body != request.body:
            request = _with_body(request, body, keep=self.given)
        if url != self.url:
            named = any(name.lower() == "host" for name in request.headers)
            if named and _netloc(url) != _netloc(self.url):
                request = request.with_headers({"Host": _netloc(url)})
            request = replace(request, path=_path(url))
        return Draft(url, request, self.given)


def modified(
    info: RequestInfo,
    raw: bytes,
    modifications: dict[str, Any],
    *,
    placeholders: re.Pattern[str] | None = None,
) -> Draft:
    """The recorded request with ``modifications``; without any it is the same bytes.

    What matches ``placeholders`` in ``params`` is not encoded, so it can be filled in later.
    """
    unknown = [name for name in modifications if name not in MODIFICATIONS]
    if unknown:
        raise ProxyError(
            f"Unknown modification {unknown[0]!r}. There are: {', '.join(MODIFICATIONS)}"
        )
    request = parse_request(raw)
    url = recorded_url = address(info, request.path)
    if "url" in modifications:
        url = str(modifications["url"])
        _target(url)
    if "params" in modifications:
        url = _with_params(url, modifications["params"], placeholders)
    headers = {str(k): str(v) for k, v in dict(modifications.get("headers") or {}).items()}
    given = {name.lower() for name in headers}
    if url != recorded_url:
        request = replace(request, path=_path(url))
        if _netloc(url) != _netloc(recorded_url) and "host" not in given:
            headers = {"Host": _netloc(url), **headers}
    if "cookies" in modifications:
        old = next((v for k, v in request.headers.items() if k.lower() == "cookie"), "")
        old = next((v for k, v in headers.items() if k.lower() == "cookie"), old)
        headers = {k: v for k, v in headers.items() if k.lower() != "cookie"}
        headers["Cookie"] = _with_cookies(old, modifications["cookies"])
    if "body" in modifications:
        request = _with_body(request, str(modifications["body"]), keep=given)
    return Draft(url, request.with_headers(headers) if headers else request, frozenset(given))


def built(method: str, url: str, headers: dict[str, str], body: str) -> Draft:
    """A request from its parts. Its length is computed, headers about framing are dropped."""
    netloc = _netloc(url)
    request = RequestText(method, _path(url), " HTTP/1.1", (), "\r\n", "")
    named = {name.lower() for name in headers}
    first = {} if "host" in named else {"Host": netloc}
    request = request.with_headers({**first, **headers})
    return Draft(url, _with_body(request, body, keep=()))


def _with_body(request: RequestText, body: str, *, keep: Iterable[str]) -> RequestText:
    # The old framing describes the old body: with both kinds in one request, the target
    # may read it as two. Framing that was asked for is part of the test and stays.
    request = replace(request.without_headers(_FRAMING_HEADERS - set(keep)), body=body)
    if body and not _FRAMING_HEADERS & set(keep):
        request = request.with_headers({"Content-Length": str(len(_encoded(body)))})
    return request


def _target(url: str) -> Target:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ProxyError(f"Invalid URL {url}: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        raise ProxyError(f"Invalid URL: {url}. It starts with http:// or https:// and a host")
    return Target(parts.hostname, port or _DEFAULT_PORTS[scheme], scheme == "https")


def _netloc(url: str) -> str:
    return urlsplit(url).netloc.rpartition("@")[2]


def _path(url: str) -> str:
    # Cut by hand: urlsplit and urlparse each change some of the paths a test needs.
    rest = url.partition("://")[2]
    start = re.search(r"[/?#]", rest)
    path = rest[start.start() :] if start else "/"
    path = path.partition("#")[0]
    return path if path.startswith("/") else f"/{path}"


def _with_params(url: str, changes: dict[str, Any], placeholders: re.Pattern[str] | None) -> str:
    """Set the changed parameters in place; every other one stays as it was written."""
    address, _, query = url.partition("#")[0].partition("?")
    left = dict(changes)
    parts: list[str] = []
    for part in query.split("&") if query else []:
        name = unquote_plus(part.partition("=")[0])
        if name not in changes:
            parts.append(part)
        elif name in left:
            parts.append(urlencode({name: left.pop(name)}))
    query = "&".join([*parts, *([urlencode(left)] if left else [])])
    # A placeholder has to survive the encoding: it is filled in, and its value encoded,
    # right before the request is sent.
    if placeholders:
        for value in changes.values():
            for placeholder in placeholders.finditer(str(value)):
                query = query.replace(quote_plus(placeholder.group(0)), placeholder.group(0))
    return f"{address}?{query}" if query else address


def _with_cookies(header: str, changes: dict[str, Any]) -> str:
    left = {str(name): str(value) for name, value in changes.items()}
    parts: list[str] = []
    for part in filter(None, (part.strip() for part in header.split(";"))):
        name = part.partition("=")[0].strip()
        parts.append(f"{name}={left.pop(name)}" if name in left else part)
    return "; ".join([*parts, *(f"{name}={value}" for name, value in left.items())])


# --- responses, of which the history holds the readable body ---


@dataclass(frozen=True)
class ResponseText:
    status: int
    headers: dict[str, str]
    body: bytes


def parse_response(raw: bytes | None) -> ResponseText | None:
    """``None`` when there is no response, or none that is HTTP."""
    if not raw:
        return None
    head, _, body = raw.replace(b"\r\n\r\n", b"\n\n", 1).partition(b"\n\n")
    first, *lines = head.decode("iso-8859-1").split("\n")
    parts = first.split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        return None
    return ResponseText(int(parts[1]), dict(filter(None, map(_header, lines))), body)


def response_summary(
    raw: bytes | None, *, mask: Callable[[str], str] | None = None
) -> dict[str, Any] | None:
    """A response as the tools show it, with the beginning of its body.

    ``mask`` takes secrets out of the body.
    """
    response = parse_response(raw)
    if response is None:
        return None
    body = response.body.decode("utf-8", "replace")
    if mask:  # before it is cut: half of a secret would not be recognized later
        body = mask(body)
    return {
        "status_code": response.status,
        "length": len(response.body),
        "headers": response.headers,
        "body": body[:_RESPONSE_BODY_MAX_CHARS],
        "body_truncated": len(body) > _RESPONSE_BODY_MAX_CHARS,
    }
