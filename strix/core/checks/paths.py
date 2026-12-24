"""Search for paths of a website that nothing links to, with word lists and ffuf.

ffuf only fetches. What an answer means is judged here: many sites answer every address
with 200, and a firewall can end the search without a word. No finding: an agent looks at
what was found.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import re
import shlex
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

from strix.core.checks import web
from strix.core.checks.source_probe import RESULTS_FOLDER


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterable

PATHS = web.CheckSpec("AO-WEB-PATHS", "WSTG-CONF-04", "hidden paths")
MODES = ("standard", "deep")
# What a result was measured with, beside the paths themselves.
LIST, ASKED, UNKNOWN_NAMES, SILENT = "= list", "= asked", "= unknown", "= silent"
NOW, GROUP, RULED = "= now ", "= group ", "= ruled "
NOTHING, ALIKE = "nothing", "like many others"

_FOLDER = "/usr/share/seclists/Discovery/Web-Content"
# The first two are short and hold what matters most.
_SMALL = ("quickhits.txt", "common.txt")
_LARGE = ("raft-small-directories.txt", "raft-small-files.txt")
# For all origins together.
SECONDS = {"standard": 1200, "deep": 4500}
_BATCH = 200
_THREADS = 5
_WAIT = 30.0
_MANY = 25
_MAX_LEADS = 16
_MAX_SIBLINGS = 300
_MAX_HITS = 1000
# Of a header, and of one line of ffuf. A target can send megabytes.
_MAX_HEADER = 2000
_MAX_LINE = 20_000
# Below the limit of Linux for one argument, also after base64.
_MAX_PART = 60_000
# With its folder. A longer name would be cut in checks.json.
_MAX_WORD = 140
# Inside of a word too ("dologout.asp"), the short ones only alone: "dropdown" is harmless.
_CHANGES = re.compile(
    r"(?i)delete|remove|log[-_]?(?:out|off)|sign[-_]?(?:out|off)|(?<!p)reset|revoke|unsub|flush"
    r"|clear[-_]?(?:cache|cookie)|cron|purge|uninstall|restart|shutdown|reboot|truncate|destroy"
    r"|killer|(?:^|[^a-z])(?:del|drop|clear|kill|stop|wipe|erase|disable|send|sendmail)(?:$|[^a-z])"
)
_HARMLESS = re.compile(r"(?i)\.(?:log|txt|sql|md|bak|old|zip|gz|tar|tgz|css|js|json|xml|swp)$")
_SHAPES = ("{}", "{}.php", "{}.html", ".{}", ".ht{}", "{}/")
_NAMES = ("ao7qx2kd", "ao7qx2kdmm4w9zt1bv")


@dataclass(frozen=True)
class Answer:
    status: int
    length: int
    words: int
    lines: int
    kind: str
    # Where it leads, with the name of the path taken out.
    target: str

    @property
    def look(self) -> str:
        """What pages of the same kind have in common."""
        text = f"{self.status} {self.kind} {self.words} {self.lines} {self.target}"
        # The number of words says nothing about a short answer: compact JSON is one word.
        return text if self.words > 20 or 300 <= self.status < 400 else f"{text} {self.length}"

    def __str__(self) -> str:
        return f"{self.status} {self.length} {self.words} {self.lines} {self.kind} {self.target}"


def _answer(text: str) -> Answer | None:
    """The opposite of ``str(answer)``."""
    parts = text.split(" ", 5)
    if len(parts) != 6 or not all(part.isdecimal() for part in parts[:4]):
        return None
    status, length, words, lines = map(int, parts[:4])
    return Answer(status, length, words, lines, parts[4], parts[5])


@dataclass(frozen=True)
class _Miss:
    """How the site answers a made-up name of one shape."""

    shape: str
    name: str
    answer: Answer
    # How much longer the answer gets with every letter of the name. None: not regular.
    grows: int | None

    def concerns(self, word: str) -> bool:
        """Whether ``word`` has this shape: a rule for dotfiles says nothing about /admin."""
        before, after = self.shape.split("{}")
        if before:
            return any(part.startswith(before) for part in word.split("/"))
        return word.endswith(after)

    def fits(self, word: str, answer: Answer) -> bool:
        own = self.answer
        if (own.status, own.kind, own.target) != (answer.status, answer.kind, answer.target):
            return False
        if 300 <= own.status < 400:
            return True
        if self.grows is not None:
            expected = own.length + self.grows * (len(word) - len(self.name))
            if answer.length == expected:
                return True
        # A page with a new token or date in it. Too vague for a short answer.
        return own.words > 20 and (own.words, own.lines) == (answer.words, answer.lines)


def clean_words(lists: Iterable[str], folder: str = "/") -> tuple[list[str], int]:
    """The words of all lists in their order, once, and how many were left out as unsafe."""
    words: dict[str, None] = {}
    left_out: set[str] = set()
    for text in lists:
        for line in text.splitlines():
            word = line.strip().lstrip("/")
            if (
                not re.fullmatch(r"[!-~]+", word)
                or re.search(r"[?#%\\]|\.\.|//", word)
                or web.clean(word) != word
                or len(folder) + len(word) > _MAX_WORD
            ):
                continue
            if _CHANGES.search(word) and not _HARMLESS.search(word):
                left_out.add(word)
                continue
            words[folder.lstrip("/") + word] = None
    return list(words), len(left_out)


def _target(location: str, asset: str, word: str) -> str:
    """Where an answer leads, without anything secret and without the word itself."""
    try:
        parts = urlsplit(location[:_MAX_HEADER])
    except ValueError:
        return "?"
    # A session can be in the parameters, a password before the host.
    path = re.sub(r";[^/]*", "", parts.path)
    host = parts.netloc.rpartition("@")[2]
    origin = f"{parts.scheme}://{host}" if parts.scheme else f"//{host}"
    origin = "" if not host or origin.lower() == asset else origin
    safe = "/:@%~!$&'()*+,="
    own = rf"(?<=/){re.escape(quote(word.rstrip('/'), safe=safe))}(?=/|$)"
    return web.clean(quote(origin, safe=safe) + re.sub(own, "{}", quote(path, safe=safe)), 80)


def _read(output: str, asset: str) -> dict[str, Answer]:
    answers: dict[str, Answer] = {}
    for line in output.splitlines():
        try:
            entry = json.loads(line)
            word = base64.b64decode(entry["input"]["FUZZ"]).decode()
            kind = str(entry["content-type"])[:_MAX_HEADER].partition(";")[0].lower()
            answers[word] = Answer(
                int(entry["status"]),
                int(entry["length"]),
                int(entry["words"]),
                int(entry["lines"]),
                re.sub(r"[^a-z0-9/+.-]", "", kind)[:40] or "-",
                _target(str(entry["redirectlocation"]), asset, word) or "-",
            )
        except (AttributeError, KeyError, RecursionError, TypeError, ValueError):
            continue
    return answers


@dataclass
class _Search:
    """What is known so far. It survives a stopped scan as an incomplete result."""

    asset: str
    words: list[str]
    mark: str
    first: frozenset[str]
    asked: int = 0
    # Names that got no answer, although the others did.
    silent: int = 0
    hits: dict[str, Answer] = field(default_factory=dict)
    groups: dict[str, tuple[int, str]] = field(default_factory=dict)
    # What the open paths of the earlier scan answer now.
    now: dict[str, Answer] = field(default_factory=dict)
    misses: list[_Miss] = field(default_factory=list)
    # Paths that a rule for the start of the name answers, see _drop_prefixes.
    ruled: dict[str, str] = field(default_factory=dict)
    _alike: dict[str, list[str]] = field(default_factory=dict)

    def is_miss(self, word: str, answer: Answer) -> bool:
        misses = [miss for miss in self.misses if miss.concerns(word)]
        if answer.status in {404, 410}:
            # Another kind of answer for "not there" comes from another program behind it.
            kinds = {miss.answer.kind for miss in misses if miss.answer.status in {404, 410}}
            return not kinds or answer.kind in {*kinds, "-"}
        return any(miss.fits(word, answer) for miss in misses)

    def add(self, part: Iterable[str], answers: dict[str, Answer]) -> None:
        for word in part:
            answer = answers.get(word)
            if answer is None:
                self.silent += 1
            elif not self.is_miss(word, answer):
                self._keep(word, answer)

    def _keep(self, word: str, answer: Answer) -> None:
        look = answer.look
        if look in self.groups:
            count, examples = self.groups[look]
            self.groups[look] = (count + 1, examples)
            return
        self.hits[word] = answer
        alike = self._alike.setdefault(look, [])
        alike.append(word)
        if len(alike) > _MANY:
            self.groups[look] = (len(alike), " ".join(alike[:3]))
            for name in alike:
                del self.hits[name]

    def _state(self, word: str, answer: Answer) -> str:
        if self.is_miss(word, answer):
            return NOTHING
        return ALIKE if answer.look in self.groups else str(answer.status)

    def restore(self, before: web.CheckResult) -> None:
        """Go on where an earlier part of the same scan ended."""
        if before.data.get(LIST) != self.mark:
            return
        asked = before.data.get(ASKED, "").partition(" ")[0]
        self.asked = min(int(asked), len(self.words)) if asked.isdecimal() else 0
        silent = before.data.get(SILENT, "")
        self.silent = int(silent) if silent.isdecimal() else 0
        for name, text in before.data.items():
            count, _, examples = text.partition(" ")
            if name.startswith(GROUP) and count.isdecimal():
                self.groups[name.removeprefix(GROUP)] = (int(count), examples)
        for word in self.words:
            if answer := _answer(before.data.get(f"/{word}", "")):
                self._keep(word, answer)

    def result(self, reason: str) -> web.CheckResult:
        result = web.CheckResult(PATHS, self.asset)
        count = f"{self.asked} of {len(self.words)}"
        plain = self.misses[0].answer if self.misses else None
        result.data = {LIST: self.mark, ASKED: count}
        if plain:
            result.data[UNKNOWN_NAMES] = f"{plain.status} {plain.kind} {plain.target}"
            result.observations["made-up names"] = f"answer {plain.status}"
        result.data |= {f"/{word}": str(answer) for word, answer in self.hits.items()}
        result.data |= {f"{GROUP}{look}": f"{n} {name}" for look, (n, name) in self.groups.items()}
        result.data |= {f"{RULED}/{word}": short for word, short in self.ruled.items()}
        result.data |= {f"{NOW}/{word}": self._state(word, a) for word, a in self.now.items()}
        result.observations["asked"] = f"{count} names"
        if self.hits:
            result.observations["found"] = str(len(self.hits))
        if self.asked < len(self.words):
            result.status = "partial" if self.asked else "failed"
            result.reason = f"{reason}, {count} names asked"
        elif self.silent:
            result.status = "partial"
            result.reason = f"{self.silent} names got no answer"
        if self.silent:
            result.data[SILENT] = str(self.silent)
        ranked = sorted(self.hits, key=lambda word: (*self._rank(word), word))
        # A result sorts its leads: the status in front puts open pages first.
        result.leads = [_lead(word, self.hits[word]) for word in ranked[:_MAX_LEADS]]
        for look, (n, name) in sorted(self.groups.items())[: 20 - _MAX_LEADS]:
            alike = f"{n} names with the same answer, like {_examples(name)}"
            result.leads.append(web.clean(f"{look[:3]} for {alike}", 300))
        return result

    def _rank(self, word: str) -> tuple[int, bool]:
        status = self.hits[word].status
        order = 0 if status < 300 else 1 if status in {401, 403} else 2 if status >= 500 else 3
        return order, word not in self.first


def _examples(names: str) -> str:
    return ", ".join(f"/{name}" for name in names.split(" "))


def _lead(word: str, answer: Answer) -> str:
    target = answer.target.replace("{}", word.rstrip("/"))
    return web.clean(f"{answer.status} /{word}" + (f" to {target}" if target != "-" else ""), 300)


def was_there(word: str, old: web.CheckResult, new: web.CheckResult) -> bool:
    """Whether the earlier scan saw a path without listing it on its own."""
    answer = _answer(new.data.get(word, ""))
    return f"{RULED}{word}" in old.data or bool(answer and f"{GROUP}{answer.look}" in old.data)


def open_paths(result: web.CheckResult) -> dict[str, int]:
    """Every path that gave a page, with its status."""
    found = {name: _answer(text) for name, text in result.data.items() if name.startswith("/")}
    return {name: a.status for name, a in found.items() if a and 200 <= a.status < 300}


def _command(asset: str, words: list[str], pause: float, agent: str) -> tuple[list[str], int]:
    speed = (
        ["-t", str(_THREADS), "-rate", str(int(1 / pause))]
        if pause <= 1
        else ["-t", "1", "-p", str(pause)]
    )
    seconds = 60 + math.ceil(len(words) * max(pause, 0.1) * 2)
    # The proxy of the sandbox is for the agents: this would bury their requests in its history.
    direct = [part for name in ("http", "https", "all") for part in ("-u", f"{name}_proxy")]
    direct += [part.upper() if part != "-u" else part for part in direct]
    argv = [
        "env",
        *direct,
        "timeout",
        "-k",
        "5",
        str(seconds),
        "ffuf",
        "-w",
        "-",
        "-u",
        f"{asset}/FUZZ",
    ]
    argv += ["-mc", "all", "-json", "-s", "-noninteractive", "-timeout", "10", *speed]
    argv += ["-H", f"User-Agent: {agent}"]
    script = f'printf "%s" "$1" | {shlex.join(argv)} | awk "length < {_MAX_LINE}"'
    return ["sh", "-c", script, "sh", "\n".join(words)], seconds + 15


async def run(
    asset: str,
    folders: list[str],
    mode: str,
    *,
    execute: Callable[[list[str], int], Awaitable[tuple[str, int]]],
    fetch: Callable[[list[dict[str, Any]]], Awaitable[list[dict[str, Any]]]],
    keep: Callable[[web.CheckResult], None],
    pause: float,
    agent: str,
    seconds: float,
    before: web.CheckResult | None = None,
    earlier: web.CheckResult | None = None,
    leads_to: str = "",
) -> web.CheckResult:
    """Ask for the names of ``mode`` below ``asset`` and stop as soon as the target blocks.

    ``folders`` are the parts of the site that the user named. ``leads_to`` is the HTTPS side
    of the same site, if that is searched as well.
    ``keep`` gets what is known after every part, ``before`` is that of a scan that goes on,
    ``earlier`` is the result of the scan that this one re-tests.
    """
    end = time.monotonic() + seconds
    search, left_out = await _prepare(asset, folders, mode, execute)
    if not search.words:
        reason = "the sandbox image has no word lists"
        return web.CheckResult(PATHS, asset, status="skipped", reason=reason)
    page = await _start_page(asset, fetch)

    async def ask(names: list[str], pause: float = pause) -> dict[str, Answer]:
        output, _code = await execute(*_command(asset, names, pause, agent))
        return _read(output, asset)

    if problem := page if not page.isdecimal() else await _learn(search, ask):
        if before is not None:
            search.restore(before)
        if search.asked:
            return search.result(problem)
        return web.CheckResult(PATHS, asset, status="failed", reason=problem)
    if leads_to and search.misses[0].answer.target.startswith(f"{leads_to}/"):
        reason = f"everything leads to {leads_to}, which is searched itself"
        return web.CheckResult(PATHS, asset, status="not_applicable", reason=reason)
    if before is not None:
        search.restore(before)
    # The earlier file may come from someone else: the same rules for its names.
    known = clean_words(["\n".join(open_paths(earlier))])[0][:_MAX_HITS] if earlier else []
    reason = await _ask_all(search, known, end, pause, page, ask, fetch, keep)
    if not reason:
        await _drop_prefixes(search, ask)
    result = search.result(reason)
    if left_out:
        result.observations["left out"] = f"{left_out} names that could change something"
    if (search.hits or search.groups) and (path := await _store(search, execute)):
        result.observations["full list"] = path
    return result


async def _ask_all(
    search: _Search,
    known: list[str],
    end: float,
    pause: float,
    page: str,
    ask: Callable[..., Awaitable[dict[str, Answer]]],
    fetch: Callable[[list[dict[str, Any]]], Awaitable[list[dict[str, Any]]]],
    keep: Callable[[web.CheckResult], None],
) -> str:
    """Ask for the ``known`` paths and all words. Returns why it ended early, or ""."""
    tried_again = False
    while known or search.asked < len(search.words):
        if time.monotonic() > end:
            return "time limit reached"
        part = known[:_BATCH] or search.words[search.asked : search.asked + _BATCH]
        control = f"ao7{hashlib.sha256(part[0].encode()).hexdigest()[:8]}"
        answers = await ask([*part, control], pause)
        checked = answers.pop(control, None)
        reason = _blocked(search, control, checked, answers, len(part))
        now = await _start_page(search.asset, fetch)
        if not reason and now != page:
            reason = f"the start page answers {now} now"
        if reason and tried_again:
            return reason
        if reason:
            # Once: too fast is not the same as not wanted.
            tried_again, pause = True, pause * 4
            await asyncio.sleep(_WAIT)
            continue
        if known:
            search.now |= {word: answers[word] for word in part if word in answers}
            known = known[_BATCH:]
            continue
        if missing := [word for word in part if word not in answers]:
            # Being asked too often is not an answer.
            again = await ask(missing, pause)
            answers |= {word: answer for word, answer in again.items() if answer.status != 429}
        search.add(part, answers)
        search.asked += len(part)
        keep(search.result("the scan was stopped before"))
        if len(search.hits) > _MAX_HITS:
            return "too many different answers"
    return ""


async def _prepare(
    asset: str,
    folders: list[str],
    mode: str,
    execute: Callable[[list[str], int], Awaitable[tuple[str, int]]],
) -> tuple[_Search, int]:
    """The names to ask for, the most useful first, and how many were left out as unsafe."""
    texts = [
        (await execute(["cat", f"{_FOLDER}/{name}"], 30))[0]
        for name in (*_SMALL, *(_LARGE if mode == "deep" else ()))
    ]
    first, _ = clean_words(texts[:1])
    words, left_out = clean_words(texts)
    small = clean_words(texts[:2])[0]
    there: list[str] = []
    for folder in folders:
        if folder != "/" and web.clean(folder, 80) == folder and re.fullmatch(r"/[!-~]+/", folder):
            # The user named a part of the site: the short lists there too.
            there += clean_words(texts[:2], folder)[0]
    if there:
        words = list(dict.fromkeys([*small, *there, *words]))
    mark = hashlib.sha256("\n".join(words).encode()).hexdigest()[:12]
    return _Search(asset, words, mark, frozenset(first)), left_out


async def _learn(search: _Search, ask: Callable[[list[str]], Awaitable[dict[str, Answer]]]) -> str:
    """Learn how made-up names are answered. Returns why that is not possible, or ""."""
    pairs = [[shape.format(name) for name in _NAMES] for shape in _SHAPES]
    answers = await ask([name for pair in pairs for name in pair])
    plain = answers.get(_NAMES[0])
    if plain is None:
        return "no answer to a made-up name"
    if plain.status == 429 or plain.status >= 500:
        return f"made-up names are answered with {plain.status}"
    for shape, (short, long) in zip(_SHAPES, pairs, strict=True):
        one, two = answers.get(short), answers.get(long)
        if one is None or two is None:
            continue
        grows, rest = divmod(two.length - one.length, len(long) - len(short))
        regular = one.status == two.status and not rest and grows >= 0
        search.misses.append(_Miss(shape, short, one, grows if regular else None))
        if not regular:
            search.misses.append(_Miss(shape, long, two, None))
    return "" if search.misses else "no answer to made-up names"


def _blocked(
    search: _Search,
    control: str,
    checked: Answer | None,
    answers: dict[str, Answer],
    wanted: int,
) -> str:
    """Whether the target stopped answering like before, which would hide everything."""
    if any(answer.status == 429 for answer in answers.values()):
        return "the target answers 429"
    if checked is None or len(answers) < wanted * 0.8:
        return "the target does not answer any more"
    # The first shape: another one can be refused by a rule for its ending.
    plain = search.misses[0].answer
    if checked.status != plain.status or not search.is_miss(control, checked):
        return f"made-up names are answered differently now ({checked.status})"
    return ""


async def _start_page(
    asset: str, fetch: Callable[[list[dict[str, Any]]], Awaitable[list[dict[str, Any]]]]
) -> str:
    """Its status, or why there is none."""
    answers = await fetch([{"url": f"{asset}/"}])
    if not answers or "error" in answers[0]:
        return web.clean(answers[0]["error"]) if answers else "no answer in time"
    return str(answers[0]["status"])


async def _drop_prefixes(
    search: _Search, ask: Callable[[list[str]], Awaitable[dict[str, Answer]]]
) -> None:
    """Keep one path where a rule answers everything that starts the same way."""
    names = {word: f"{word.rstrip('/')}7qx" for word in sorted(search.hits)[:_MAX_SIBLINGS]}
    if not names:
        return
    answers = await ask(list(names.values()))
    ruled = {
        word: search.hits[word].look
        for word, sibling in names.items()
        if (answer := answers.get(sibling)) and answer.look == search.hits[word].look
    }
    for word, look in ruled.items():
        starts = (word[:end].rstrip("/") for end in range(1, len(word)))
        short = next((s for s in starts if s != word and ruled.get(s) == look), None)
        if short:
            del search.hits[word]
            search.ruled[word] = f"like /{short}"


async def _store(
    search: _Search, execute: Callable[[list[str], int], Awaitable[tuple[str, int]]]
) -> str:
    """Write all hits to a file for the agents and return its path, "" if that failed."""
    name = re.sub(r"[^A-Za-z0-9.-]+", "-", search.asset.partition("://")[2])
    path = f"{RESULTS_FOLDER}/paths-{search.asset.partition(':')[0]}-{name}.txt"
    lines = sorted(_lead(word, answer) for word, answer in search.hits.items())
    for look, (count, names) in sorted(search.groups.items()):
        lines.append(f"{look[:3]} for {count} names with the same answer: {_examples(names)}")
    text = "".join(f"{line}\n" for line in lines).encode()
    script = 'mkdir -p "$(dirname "$1")" && : > "$1"'
    _, code = await execute(["sh", "-c", script, "sh", path], 30)
    for at in range(0, len(text), _MAX_PART):
        part = base64.b64encode(text[at : at + _MAX_PART]).decode()
        script = 'printf "%s" "$2" | base64 -d >> "$1"'
        _, failed = await execute(["sh", "-c", script, "sh", path, part], 30)
        code = code or failed
    return "" if code else path
