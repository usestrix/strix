"""The newest rules for one scan (``--fresh-rules``) instead of those in the sandbox image.

They come from GitHub to this computer, never from inside the sandbox, and nothing about
the scan is sent. Only templates that are approved by name are taken, and the new text of
each has to pass the same filter again. nuclei refuses one without a valid signature.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import re
import tarfile
import threading
import time
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests
import yaml

from strix.core.checks import nuclei, template_filter


logger = logging.getLogger(__name__)

# Below the workspace, where the other files of the checks are.
ARCHIVE_WORKSPACE_PATH = ".strix/checks/rules.tar"
ARCHIVE_SANDBOX_PATH = f"/workspace/{ARCHIVE_WORKSPACE_PATH}"
SANDBOX_FOLDER = "/tmp/amberowl-rules"  # noqa: S108  # nosec B108 - inside the sandbox
_RELEASE = "https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"
_TEMPLATES = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/{}.tar.gz"
_LIBRARIES = (
    "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json"
)
_HOSTS = {"api.github.com", "github.com", "codeload.github.com", "raw.githubusercontent.com"}
_MAX_DOWNLOAD = 60_000_000
_MAX_UNPACKED = 300_000_000
_MAX_TEMPLATE = 200_000
_SECONDS = 90
# Fewer means that the release or the rules are built differently now.
_LEAST_TEMPLATES = 0.8
_LEAST_LIBRARIES = 40


@dataclass(frozen=True)
class FreshRules:
    """Rules of today, or the reason why there are none."""

    rule_sets: dict[str, str]
    templates: dict[str, dict[str, Any]]
    archive: bytes = b""
    problem: str = ""

    def sandbox_files(self) -> list[dict[str, Any]]:
        if not self.archive:
            return []
        return [{"workspace_path": ARCHIVE_WORKSPACE_PATH, "content": self.archive}]


def _no_login(request: requests.PreparedRequest) -> requests.PreparedRequest:
    """Keeps requests from sending a login of the user from ``~/.netrc``."""
    return request


class _Limited(io.RawIOBase):
    """The unpacked archive, up to a limit. Counts what tarfile itself reads as well."""

    def __init__(self, archive: bytes) -> None:
        self._unpacker, self._rest = zlib.decompressobj(wbits=31), archive
        self._left = _MAX_UNPACKED

    def read(self, size: int = -1) -> bytes:
        data = self._unpacker.decompress(self._rest, max(size, 1))
        self._rest = self._unpacker.unconsumed_tail
        self._left -= len(data)
        if self._left < 0:
            raise ValueError("the archive is too large")
        return data


def _download(url: str, end: float, stop: threading.Event) -> bytes:
    for _ in range(4):
        if urlsplit(url).scheme != "https" or urlsplit(url).hostname not in _HOSTS:
            raise ValueError("an unexpected address")
        with requests.get(
            url, timeout=15, stream=True, allow_redirects=False, auth=_no_login
        ) as reply:
            if reply.is_redirect:
                url = urljoin(url, reply.headers["Location"])
                continue
            reply.raise_for_status()
            data = bytearray()
            for part in reply.iter_content(1 << 16):
                data += part
                if len(data) > _MAX_DOWNLOAD:
                    raise ValueError("a file is too large")
                if stop.is_set() or time.monotonic() > end:
                    raise TimeoutError("it took too long")
            return bytes(data)
    raise ValueError("too many redirects")


def _approved(archive: bytes) -> dict[str, tuple[dict[str, Any], bytes]]:
    """The approved templates of a release that still only read, by name."""
    wanted = {entry["path"]: name for name, entry in nuclei.templates_for("deep").items()}
    found: dict[str, tuple[dict[str, Any], bytes]] = {}
    with tarfile.open(fileobj=_Limited(archive), mode="r|") as release:
        for member in release:
            path = member.name.partition("/")[2]
            if path not in wanted or not member.isfile() or member.size > _MAX_TEMPLATE:
                continue
            file = release.extractfile(member)
            data = file.read() if file else b""
            text = data.decode("utf-8", "replace")
            if template_filter.reason_against(text):
                continue
            template = template_filter.parse(text)
            if template.get("id") == wanted[path]:
                entry = {
                    "path": path,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "requests": template_filter.request_count(template),
                }
                found[wanted[path]] = (entry, data)
    return found


def _pack(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return buffer.getvalue()


def _check_libraries(libraries: bytes) -> None:
    rules = json.loads(libraries)
    if sum(1 for rule in rules.values() if rule["extractors"]) < _LEAST_LIBRARIES:
        raise ValueError("too few libraries")


def _load(stop: threading.Event) -> FreshRules:
    end = time.monotonic() + _SECONDS
    tag = str(json.loads(_download(_RELEASE, end, stop))["tag_name"])
    if not re.fullmatch(r"v\d{1,4}\.\d{1,4}\.\d{1,4}", tag):
        raise ValueError("an unexpected release name")
    libraries = _download(_LIBRARIES, end, stop)
    _check_libraries(libraries)
    found = _approved(_download(_TEMPLATES.format(tag), end, stop))
    if len(found) < _LEAST_TEMPLATES * len(nuclei.templates_for("deep")):
        raise ValueError("too few approved templates in the release")
    files = {f"nuclei-templates/{entry['path']}": data for entry, data in found.values()}
    return FreshRules(
        rule_sets={
            "date": datetime.now(UTC).date().isoformat(),
            "nuclei_templates": tag.removeprefix("v"),
            "retire": f"sha256:{hashlib.sha256(libraries).hexdigest()[:16]}",
            "source": "newest",
        },
        templates={name: entry for name, (entry, _data) in found.items()},
        archive=_pack({**files, "retire/jsrepository.json": libraries}),
    )


def load_fresh_rules(stop: threading.Event) -> FreshRules:
    """Never raises: without the newest rules the scan uses those of the image."""
    try:
        return _load(stop)
    except (
        requests.RequestException,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        MemoryError,
        EOFError,
        RecursionError,
        zlib.error,
        tarfile.TarError,
        yaml.YAMLError,
    ) as error:
        logger.warning("the newest rules could not be loaded: %s", error)
        return FreshRules({}, {}, problem=type(error).__name__)


async def fetch_fresh_rules() -> FreshRules:
    """``load_fresh_rules`` beside the event loop. Stops soon when the scan is cancelled."""
    stop = threading.Event()
    try:
        work = asyncio.to_thread(load_fresh_rules, stop)
        return await asyncio.wait_for(work, _SECONDS + 30)
    except TimeoutError:
        return FreshRules({}, {}, problem="TimeoutError")
    finally:
        # A thread cannot be cancelled, and the program would wait for it to end.
        stop.set()
