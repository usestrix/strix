"""Probe one captured request for inputs the server handles abnormally.

1. Replay the request three times unchanged: the baseline (statuses, error
   text, JSON shape) that every other answer is compared with.
2. Breadth: the few highest-yield mutations (quote, template marker, type flip,
   duplicated parameter) on every input point, most interesting names first.
3. Depth: every remaining mutation on the points that showed any signal.
4. Confirm: each high-tier signal is re-sent once and kept only if it repeats.

A 429 or a WAF block that the baseline did not show stops the run: blocked
answers say nothing about the application.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from strix.core.anomaly import (
    FAMILIES,
    Baseline,
    Family,
    Mutation,
    Point,
    Signal,
    apply,
    injection_points,
    mutations,
    score,
)
from strix.core.replay import Budget, CapturedRequest, Replayer, ReplayTransport, is_unsafe
from strix.core.traffic import block_codes, detect_waf, is_block_page, retry_after


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from strix.core.http_diff import HttpResponse


MAX_REQUESTS = 60
MIN_REQUESTS = 8
MAX_UNSAFE_REQUESTS = 20
BASELINE_SENDS = 3
BREADTH_PER_POINT = 4
TOP_ANOMALIES = 10

Aborted = Literal["rate_limited", "waf_blocking"]


def _raw(response: HttpResponse) -> str:
    head = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
    return f"HTTP {response.status}\n{head}\n\n{response.body[:4000]}"


def _blocked(
    response: HttpResponse, baseline_waf: str | None, *, first: bool = False
) -> tuple[Aborted, str] | None:
    raw = _raw(response)
    if response.status == 429:
        return "rate_limited", retry_after(raw)
    waf = detect_waf(raw)
    # A site behind a vendor shows its headers on every reply, the baseline included;
    # only a block page or a vendor that was not there before is a block.
    appeared = waf and not first and waf != baseline_waf and response.status in block_codes()
    if appeared or is_block_page(raw, response.status):
        return "waf_blocking", waf or "unknown"
    return None


class _Probe:
    """One probing run: sends, scores and remembers what it tried."""

    def __init__(self, replayer: Replayer, request: CapturedRequest) -> None:
        self.replayer = replayer
        self.request = request
        self.aborted: tuple[Aborted, str] | None = None
        self.baseline_waf: str | None = None
        self.baseline: Baseline | None = None
        self.tried: list[dict[str, Any]] = []
        self.confirmed: dict[Point, set[str]] = {}
        self.errors = 0
        self.refusals = 0

    @property
    def stopped(self) -> bool:
        return self.aborted is not None or self.replayer.budget.exhausted

    async def send(
        self, url: str, body: str, what: str
    ) -> tuple[HttpResponse | None, str | None, str | None]:
        sent = await self.replayer.send(
            method=self.request.method,
            url=url,
            headers=self.request.headers,
            body=body,
            as_identity="the captured session",
            purpose=f"probe request {self.request.id} with {what}",
        )
        if sent.response is not None and self.baseline is not None:
            blocked = _blocked(sent.response, self.baseline_waf)
            if blocked is not None:
                self.aborted = blocked
                return None, sent.request_id, f"blocked: {blocked[0]}"
        return sent.response, sent.request_id, sent.error

    async def take_baseline(self) -> str | None:
        """Replay unchanged; returns why no baseline could be taken, or None."""
        replies: list[HttpResponse] = []
        for _ in range(BASELINE_SENDS):
            response, _, error = await self.send(self.request.url, self.request.body, "no change")
            if response is None:
                return f"baseline failed: {error}"
            blocked = _blocked(response, None, first=True)
            if blocked is not None:
                self.aborted = blocked
                return f"the baseline itself is blocked ({blocked[0]})"
            replies.append(response)
        self.baseline_waf = detect_waf(_raw(replies[0]))
        self.baseline = Baseline.of(replies)
        return None

    async def try_mutation(self, point: Point, mutation: Mutation) -> dict[str, Any] | None:
        assert self.baseline is not None
        try:
            variant = apply(self.request.url, self.request.body, point, mutation)
        except (KeyError, IndexError, TypeError, ValueError):
            return None  # the body no longer has this shape: skip, never fail the run
        response, replay_id, error = await self.send(
            variant.url, variant.body, f"{mutation.key} at {point.label}"
        )
        if response is None:
            if error and not self.aborted and not self.replayer.budget.exhausted:
                self.errors += 1
            return None
        if response.status in {403, 406} and response.status not in self.baseline.statuses:
            self.refusals += 1
        signals = score(self.baseline, point, mutation, response)
        entry: dict[str, Any] = {
            "point": point.label,
            "family": mutation.family,
            "mutation": mutation.key,
            "status": response.status,
            "signals": [{"signal": s.name, "detail": s.detail} for s in signals],
            "_signals": signals,
            "_mutation": mutation,
            "_point": point,
        }
        if replay_id:
            entry["replay_request_id"] = replay_id
        return entry

    async def run(self, point: Point, todo: list[Mutation]) -> bool:
        """Try ``todo`` on ``point``; False when the run stopped before the end."""
        for mutation in todo:
            if self.stopped:
                return False
            entry = await self.try_mutation(point, mutation)
            if entry is not None:
                self.tried.append(entry)
                await self.confirm(entry)
        return True

    async def confirm(self, entry: dict[str, Any]) -> None:
        """Re-send a new high-tier signal at once; keep it only if it repeats.

        Done inline so a hit costs one request more right away, instead of
        waiting for budget that breadth may already have spent. A signal already
        confirmed at this point is not confirmed again.
        """
        high = {s.name for s in entry["_signals"] if s.high}
        point: Point = entry["_point"]
        if not high or high <= self.confirmed.get(point, set()) or self.stopped:
            return
        again = await self.try_mutation(point, entry["_mutation"])
        if again is None:
            return
        repeated = high & {s.name for s in again["_signals"]}
        entry["confirmed"] = bool(repeated)
        self.confirmed.setdefault(point, set()).update(repeated)


def _rank(entry: dict[str, Any]) -> tuple[int, int]:
    signals: list[Signal] = entry["_signals"]
    high = any(s.high for s in signals)
    return (0 if entry.get("confirmed") else 1 if high else 2, -len(signals))


def _public(entry: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in entry.items() if not k.startswith("_")}
    out["tier"] = "high" if any(s.high for s in entry["_signals"]) else "low"
    return out


def _refusal(
    request: CapturedRequest,
    *,
    include_unsafe_methods: bool,
    families: list[str] | None,
) -> tuple[str | None, set[Family] | None]:
    """Why ``request`` cannot be probed as asked (or None), and the families to use."""
    if is_unsafe(request.method) and not include_unsafe_methods:
        return (
            "state-changing method; pass include_unsafe_methods=true to probe it "
            "(every send goes through the action check, at most 20)"
        ), None
    if not families:
        return None, None
    asked = {x.strip().lower() for x in families}
    wanted: set[Family] = {f for f in FAMILIES if f in asked}
    return (None if wanted else f"families must be among {', '.join(FAMILIES)}"), wanted


async def run_probe_anomalies(
    transport: ReplayTransport,
    request_id: str,
    *,
    params: list[str] | None = None,
    families: list[str] | None = None,
    max_requests: int = MAX_REQUESTS,
    include_unsafe_methods: bool = False,
    approve: Callable[[dict[str, Any]], Awaitable[str | None]] | None = None,
) -> dict[str, Any]:
    """Probe ``request_id``; see the module doc."""
    budget = Budget(max(MIN_REQUESTS, min(max_requests, MAX_REQUESTS)), MAX_UNSAFE_REQUESTS)
    replayer = Replayer(
        transport, approve, budget, allow_unsafe=include_unsafe_methods, tool_name="probe_anomalies"
    )
    result: dict[str, Any] = {"request_id": request_id.strip()}
    request, error = await replayer.fetch(request_id.strip())
    if request is None:
        return {**result, "status": "skipped", "note": error or "request not found"}
    result.update(method=request.method.upper(), url=request.url)
    refusal, wanted = _refusal(
        request, include_unsafe_methods=include_unsafe_methods, families=families
    )
    only = {p.strip() for p in params or [] if p.strip()} or None
    points = injection_points(request.url, request.headers, request.body, only)
    if refusal is None and not points:
        refusal = "no input points to probe"
    if refusal is not None:
        return {**result, "status": "skipped", "note": refusal}

    probe = _Probe(replayer, request)
    failure = await probe.take_baseline()
    if failure is not None:
        status = "aborted" if probe.aborted else "error"
        return {**result, "status": status, "note": failure, "requests_sent": budget.total}
    assert probe.baseline is not None

    plan = {point: mutations(point, wanted) for point in points}
    untested = [
        point.label
        for point in points
        if not await probe.run(point, plan[point][:BREADTH_PER_POINT])
    ]
    for point in points:
        if any(e["_point"] == point and e["_signals"] for e in probe.tried):
            await probe.run(point, plan[point][BREADTH_PER_POINT:])

    findings = sorted((e for e in probe.tried if e["_signals"]), key=_rank)
    result.update(
        status="aborted" if probe.aborted else "done",
        baseline_statuses=sorted(probe.baseline.statuses),
        points=[p.label for p in points],
        points_untested=untested,
        mutations_tried=len(probe.tried),
        anomalies=[_public(e) for e in findings[:TOP_ANOMALIES]],
        anomalies_total=len(findings),
        requests_sent=budget.total,
        budget_exhausted=budget.exhausted,
    )
    if probe.errors:
        result["send_errors"] = probe.errors
    if probe.refusals:
        # No known block page, so either the application or a custom WAF page.
        result["refused_probes"] = probe.refusals
    if probe.aborted:
        kind, detail = probe.aborted
        result["aborted"] = kind
        result["retry_after" if kind == "rate_limited" else "waf"] = detail
    return result
