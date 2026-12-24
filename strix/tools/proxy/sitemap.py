"""The recorded traffic as a tree: hosts, folders and endpoints.

An endpoint is a method and a path. Its id is written like the request,
``GET https://shop.test:443/api/orders``, and the id of a folder ends with a slash,
``https://shop.test:443/api/``, so an agent can also write an id itself.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl

from strix.tools.proxy.backend import ProxyError


PAGE_SIZE = 30
RAW_LIMIT = 64 * 1024  # bytes of a request that are read for the names of its inputs
_RELATED = 30
_MAX_PARAMETERS = 100
_MAX_FIELDS = 1000
_ID = re.compile(
    r"(?:(?P<method>\S+) )?(?P<scheme>https?)://(?P<address>[^/]+)(?P<path>/.*)?", re.S
)

# host, port, is_tls, method, path, number of requests, newest id, statuses
type Endpoint = tuple[str, int, int, str, str, int, int, str | None]


@dataclass(frozen=True)
class Place:
    """A host, a folder or, with a method, an endpoint."""

    host: str
    port: int
    is_tls: bool
    path: str = "/"
    method: str | None = None

    @classmethod
    def parse(cls, entry_id: str) -> Place:
        found = _ID.fullmatch(entry_id)
        host, colon, port = found["address"].rpartition(":") if found else ("", "", "")
        if found and not (colon and port.isdigit()):
            host, port = found["address"], "443" if found["scheme"] == "https" else "80"
        if not found or not host or len(port) > 5:
            raise ProxyError(
                f"{entry_id} is no sitemap entry. Take an id from list_sitemap, for example "
                "https://shop.test:443/api/ or GET https://shop.test:443/api/orders"
            )
        path = found["path"] or "/"
        if not found["method"] and not path.endswith("/"):
            path += "/"
        return cls(host.strip("[]"), int(port), found["scheme"] == "https", path, found["method"])

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        address = f"http{'s' * self.is_tls}://{host}:{self.port}{self.path}"
        return f"{self.method} {address}" if self.method else address

    def condition(self) -> tuple[str, list[str | int | float | bytes]]:
        where = "host = ? COLLATE NOCASE AND port = ? AND is_tls = ?"
        values: list[str | int | float | bytes] = [self.host, self.port, int(self.is_tls)]
        if self.method:
            return f"{where} AND method = ? AND path = ?", [*values, self.method, self.path]
        if self.path == "/":
            return where, values
        return f"{where} AND substr(path, 1, ?) = ?", [*values, len(self.path), self.path]


def _statuses(text: str | None) -> list[int]:
    return sorted(int(status) for status in (text or "").split(",") if status)


def _missing(endpoint: Endpoint) -> bool:
    """Whether nothing was ever found there, as with most guesses of a path scanner."""
    return _statuses(endpoint[7]) in ([], [404])


def _place(endpoint: Endpoint) -> Place:
    host, port, is_tls, method, path, *_ = endpoint
    return Place(host.lower(), port, bool(is_tls), path, method)


def _endpoint_entry(endpoint: Endpoint) -> dict[str, Any]:
    place = _place(endpoint)
    return {
        "id": str(place),
        "kind": "endpoint",
        "label": f"{place.method} {place.path}",
        "has_descendants": False,
        "requests": endpoint[5],
        "status_codes": _statuses(endpoint[7]),
        "last_request_id": str(endpoint[6]),
    }


def _group_entry(place: Place, below: list[Endpoint]) -> dict[str, Any]:
    is_host = place.path == "/"
    return {
        "id": str(place),
        "kind": "host" if is_host else "folder",
        "label": str(place).removesuffix("/") if is_host else place.path,
        "has_descendants": True,
        "endpoints": len(below),
        "requests": sum(endpoint[5] for endpoint in below),
    }


def _children(endpoints: list[Endpoint], parent: Place | None) -> list[dict[str, Any]]:
    if parent is None:
        hosts: dict[tuple[str, int, bool], list[Endpoint]] = {}
        for endpoint in endpoints:
            key = (endpoint[0].lower(), endpoint[1], bool(endpoint[2]))
            hosts.setdefault(key, []).append(endpoint)
        return [_group_entry(Place(*key), below) for key, below in hosts.items()]
    folders: dict[Place, list[Endpoint]] = {}
    found: list[Endpoint] = []
    for endpoint in endpoints:
        place = _place(endpoint)
        folder, slash, _ = place.path[len(parent.path) :].partition("/")
        if slash and place.path.startswith("/"):
            below = Place(place.host, place.port, place.is_tls, f"{parent.path}{folder}/")
            folders.setdefault(below, []).append(endpoint)
        else:
            found.append(endpoint)
    groups = [_group_entry(place, below) for place, below in folders.items()]
    return [*groups, *map(_endpoint_entry, found)]


def entry_page(
    endpoints: list[Endpoint], parent: Place | None, *, everything: bool, page: int
) -> dict[str, Any]:
    """The hosts, or what lies below ``parent``: its children, or all its endpoints."""
    there = [endpoint for endpoint in endpoints if not _missing(endpoint)]
    if parent is not None and everything:
        entries = [_endpoint_entry(endpoint) for endpoint in there]
    else:
        entries = _children(there, parent)
    page = max(1, page)
    pages = -(-len(entries) // PAGE_SIZE)
    return {
        "success": True,
        "entries": entries[(page - 1) * PAGE_SIZE : page * PAGE_SIZE],
        "page": page,
        "page_size": PAGE_SIZE,
        "total_pages": pages,
        "total_count": len(entries),
        "has_more": page < pages,
        "hidden_without_content": len(endpoints) - len(there),
    }


def entry_details(place: Place, endpoints: list[Endpoint], newest: list[Any]) -> dict[str, Any]:
    """An entry with its newest requests and, for an endpoint, the names of its inputs."""
    if place.method:
        entry: dict[str, Any] = _endpoint_entry(endpoints[0]) if endpoints else {"id": str(place)}
        entry["parameters"], complete = _parameters(newest)
        if not complete:
            entry["parameters_note"] = (
                "There may be more inputs: they are too many, or a request was too large to read. "
                "Look at the related requests"
            )
    else:
        entry = _group_entry(place, endpoints)
    entry["related_requests"] = {
        "requests": [
            {
                "id": str(number),
                "method": method,
                "path": path,
                "query": query,
                "status_code": status,
                "length": length,
            }
            for number, method, path, query, status, length, _ in newest[:_RELATED]
        ],
        "total_count": sum(endpoint[5] for endpoint in endpoints),
    }
    return {"success": True, "entry": entry}


def _parameters(newest: list[Any]) -> tuple[dict[str, list[str]], bool]:
    """The names of the inputs, and whether these are all of them."""
    query: dict[str, None] = {}
    body: dict[str, None] = {}
    for row in newest:
        query |= dict.fromkeys(name for name, _ in _pairs(row[3]))
        head, _, content = bytes(row[6]).replace(b"\r\n", b"\n").partition(b"\n\n")
        body |= dict.fromkeys(_body_names(head.lower(), content))
    complete = max(len(query), len(body)) <= _MAX_PARAMETERS and not any(
        len(row[6]) >= RAW_LIMIT or row[3].count("&") >= _MAX_FIELDS for row in newest
    )
    names = {"query": list(query)[:_MAX_PARAMETERS], "body": list(body)[:_MAX_PARAMETERS]}
    return names, complete


def _pairs(text: str) -> list[tuple[str, str]]:
    first = "&".join(text.split("&", _MAX_FIELDS)[:_MAX_FIELDS])
    return parse_qsl(first, keep_blank_values=True)


def _body_names(head: bytes, content: bytes) -> list[str]:
    if b"x-www-form-urlencoded" in head:
        return [name for name, _ in _pairs(content.decode("utf-8", "replace"))]
    if b"json" in head:
        try:
            value = json.loads(content)
        except (ValueError, RecursionError):
            return []
        return list(map(str, value)) if isinstance(value, dict) else []
    return re.findall(r'form-data; name="([^"\n]+)"', content.decode("utf-8", "replace"))
