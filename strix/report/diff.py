"""Compare findings between two completed Strix runs."""

from __future__ import annotations

import json
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from strix.core.paths import RUNS_DIR_NAME, run_dir_for, run_record_path
from strix.report.sarif import _build_physical_locations, _weakness_id, fingerprints_for_finding
from strix.report.writer import read_run_record


if TYPE_CHECKING:
    from collections.abc import Callable, Hashable


MatchMode = Literal["strict", "class"]

_SCAN_MODE_RANK = {"quick": 0, "standard": 1, "deep": 2}

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

#: Gap kinds a run's ``coverage.json`` uses for work the scan never examined:
#: the kinds :mod:`strix.report.coverage` writes. ``completeness.complete``
#: stays true through them, yet each names surfaces in scope that were left
#: untested, so any one of them makes a re-test incomplete.
_UNEXAMINED_WORK_GAP_KINDS: frozenset[str] = frozenset(
    {
        "needs_follow_up",
        "unrecorded_risk_class",
        "agent_recorded_no_coverage",
    }
)

_TOKEN_PREFIXES = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "x-access-token",
    "xox",
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "sig",
        "signature",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
    }
)


_TARGET_DETAIL_KEYS: dict[str, str] = {
    "repository": "target_repo",
    "local_code": "target_path",
    "web_application": "target_url",
    "ip_address": "target_ip",
    "api_spec": "target_spec",
}
_BARE_HOST_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?")
_BARE_HOST_URL_RE = re.compile(r"https?://" + _BARE_HOST_RE.pattern)
_SCP_REPO_RE = re.compile(r"([^@/\s]+)@([^:/\s]+):(.+)")


class DiffError(ValueError):
    """A run could not be resolved or its artifacts could not be read."""


@dataclass(frozen=True)
class FindingSnapshot:
    """One finding as loaded from ``vulnerabilities.json`` plus SARIF identity."""

    id: str
    title: str
    severity: str
    location: str
    primary: str | None
    class_hash: str | None
    move_key: str | None = None
    move_key_without_weakness: tuple[str, str, str, str, str] | None = None
    weakness: str | None = None
    #: Normalized unredacted report target for internal matching and coverage;
    #: never exposed in output.
    target: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DiffFinding:
    """A finding as it appears in a diff section (new / fixed / still present)."""

    title: str
    location: str
    severity: str
    id_baseline: str | None
    id_current: str | None
    severity_baseline: str | None
    severity_current: str | None
    location_baseline: str | None
    location_current: str | None

    def to_json(self) -> dict[str, Any]:
        return {
            "id_baseline": self.id_baseline,
            "id_current": self.id_current,
            "location": self.location,
            "location_baseline": self.location_baseline,
            "location_current": self.location_current,
            "severity": self.severity,
            "severity_baseline": self.severity_baseline,
            "severity_current": self.severity_current,
            "title": self.title,
        }


@dataclass(frozen=True)
class RunMeta:
    name: str
    path: str
    started_at: str
    ended_at: str
    scan_mode: str
    targets: list[str]
    status: str
    raw_targets: list[str] = field(compare=False, repr=False)
    #: Resolved unredacted identity of each target in ``targets_info`` (see
    #: :func:`_scanned_identity`); never exposed in output.
    tested_targets: frozenset[str] = field(default_factory=frozenset, compare=False, repr=False)
    #: Whether ``diff_scope.active`` was true in ``run.json``.
    diff_scope_active: bool = field(default=False, compare=False, repr=False)
    withdrawn_titles: Counter[str] = field(default_factory=Counter, compare=False, repr=False)
    #: ``completeness.complete`` from the run's ``coverage.json``, or None
    #: when the run saved no readable coverage record.
    coverage_complete: bool | None = field(default=None, compare=False, repr=False)
    #: Distinct unexamined-work gap kinds recorded by the run's
    #: ``coverage.json`` (see :data:`_UNEXAMINED_WORK_GAP_KINDS`), empty when
    #: none are recorded.
    coverage_gap_kinds: tuple[str, ...] = field(default_factory=tuple, compare=False, repr=False)

    @property
    def completed(self) -> bool:
        return self.status.strip().lower() == "completed"

    @property
    def coverage_partial(self) -> bool:
        """Whether the run's own coverage record says it did not cover its scope.

        The record says so in two ways the producer keeps apart: the run
        stopped short (``completeness.complete`` is false), or its ``gaps``
        list names work the scan never examined, which the completeness
        flag stays true through.
        """
        return self.coverage_complete is False or bool(self.coverage_gap_kinds)

    def to_json(self) -> dict[str, Any]:
        return {
            "ended_at": self.ended_at,
            "name": self.name,
            "path": self.path,
            "scan_mode": self.scan_mode,
            "started_at": self.started_at,
            "status": self.status,
            "targets": list(self.targets),
        }


@dataclass(frozen=True)
class RunDiff:
    baseline: RunMeta
    current: RunMeta
    match: MatchMode
    warnings: list[str]
    new: list[DiffFinding]
    fixed: list[DiffFinding]
    still_present: list[DiffFinding]
    not_rechecked: list[DiffFinding]
    withdrawn: list[DiffFinding] = field(default_factory=list)

    @property
    def scope_narrowed(self) -> bool:
        """Whether the current run narrowed the baseline's scan mode, targets, or diff scope."""
        return (
            not _covers_scan_mode(self.current.scan_mode, self.baseline.scan_mode)
            or not _covers_targets(self.current, self.baseline)
            or _narrowed_diff_scope(self.current, self.baseline)
        )

    @property
    def severity_changed(self) -> int:
        return sum(
            1
            for finding in self.still_present
            if finding.severity_baseline != finding.severity_current
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "baseline": self.baseline.to_json(),
            "current": self.current.to_json(),
            "fixed": [finding.to_json() for finding in self.fixed],
            "match": self.match,
            "new": [finding.to_json() for finding in self.new],
            "not_rechecked": [finding.to_json() for finding in self.not_rechecked],
            "still_present": [finding.to_json() for finding in self.still_present],
            "summary": {
                "fixed": len(self.fixed),
                "new": len(self.new),
                "not_rechecked": len(self.not_rechecked),
                "severity_changed": self.severity_changed,
                "still_present": len(self.still_present),
                "withdrawn": len(self.withdrawn),
            },
            "warnings": list(self.warnings),
            "withdrawn": [finding.to_json() for finding in self.withdrawn],
        }


def resolve_run_spec(spec: str, *, cwd: Path | None = None) -> Path:
    """Resolve a run name under ``./strix_runs`` or a path to a run directory."""
    base = cwd or Path.cwd()
    expanded = Path(spec).expanduser()
    if _looks_like_path(spec, expanded):
        candidate = expanded if expanded.is_absolute() else (base / expanded)
        if run_record_path(candidate).is_file():
            return candidate
        message = f"No run directory at {spec}."
        raise DiffError(message)

    named = run_dir_for(spec, cwd=base)
    if run_record_path(named).is_file():
        return named

    relative = base / spec
    if run_record_path(relative).is_file():
        return relative

    message = f"No run named '{spec}' under ./{RUNS_DIR_NAME}."
    raise DiffError(message)


def load_run(run_dir: Path) -> tuple[RunMeta, list[FindingSnapshot]]:
    """Load ``run.json`` + ``vulnerabilities.json`` from a run directory.

    A completed scan with no findings does not write ``vulnerabilities.json``;
    that absence is an empty report, not an error.
    """
    if not run_record_path(run_dir).is_file():
        message = f"No run directory at {run_dir}."
        raise DiffError(message)
    try:
        record = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        raise DiffError(str(exc)) from exc

    meta = _meta(run_dir, record)
    findings_path = run_dir / "vulnerabilities.json"
    if not findings_path.is_file():
        return meta, []
    try:
        raw = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        message = f"vulnerabilities.json at {findings_path} is unreadable: {exc}"
        raise DiffError(message) from exc
    items = _finding_objects(raw, findings_path)

    target_aliases = _target_aliases(record)
    findings = [_snapshot(item, target_aliases) for item in items]
    return meta, findings


def compare_runs(
    baseline_dir: Path,
    current_dir: Path,
    *,
    match: MatchMode = "strict",
) -> RunDiff:
    """Classify findings in *current_dir* relative to *baseline_dir*."""
    baseline_meta, baseline_findings = load_run(baseline_dir)
    current_meta, current_findings = load_run(current_dir)
    unmatched_current, unmatched_baseline, matched_pairs = _match_snapshots(
        baseline_findings,
        current_findings,
        match=match,
    )
    new = [_new(item) for item in unmatched_current]
    still_present = [_still(before, after) for before, after in matched_pairs]
    # A running or interrupted re-test may already have saved one finding
    # while others have not been checked, and a narrower scan mode, a dropped
    # target, or an active diff scope the baseline did not have may never have
    # looked. A completed run whose coverage record says it stopped short (an
    # agent died or was still live, or the run hit a budget ceiling) is partial
    # too, and so is one whose record names work the scan never examined (an
    # open needs_follow_up, an unrecorded risk class, an agent that recorded
    # nothing), which the completeness flag alone stays true through. Those
    # absences are unknown, not fixes.
    retest_full = (
        current_meta.completed
        and not current_meta.coverage_partial
        and _covers_scan_mode(current_meta.scan_mode, baseline_meta.scan_mode)
        and not _narrowed_diff_scope(current_meta, baseline_meta)
    )
    covers_baseline = retest_full and _covers_targets(current_meta, baseline_meta)
    # Deletion records omit locations. Pair one withdrawal per finding only
    # when the title count covers every unmatched candidate for that title.
    # If there are fewer withdrawals, the candidates are all ambiguous.
    baseline_counts = Counter(_normalized_title(item.title) for item in unmatched_baseline)
    withdrawn: list[DiffFinding] = []
    fixed: list[DiffFinding] = []
    not_rechecked: list[DiffFinding] = []
    for snapshot in unmatched_baseline:
        item = _fixed(snapshot)
        title = _normalized_title(snapshot.title)
        withdrawal_count = current_meta.withdrawn_titles[title]
        finding_retested = covers_baseline or (
            retest_full
            and snapshot.target is not None
            and snapshot.target in current_meta.tested_targets
        )
        if withdrawal_count >= baseline_counts[title]:
            withdrawn.append(item)
        elif withdrawal_count or not finding_retested:
            not_rechecked.append(item)
        else:
            fixed.append(item)
    return RunDiff(
        baseline=baseline_meta,
        current=current_meta,
        match=match,
        warnings=_warnings(baseline_meta, current_meta),
        new=_sort_findings(new),
        fixed=_sort_findings(fixed),
        still_present=_sort_findings(still_present),
        not_rechecked=_sort_findings(not_rechecked),
        withdrawn=_sort_findings(withdrawn),
    )


def _covers_scan_mode(current: str, baseline: str) -> bool:
    """Whether a run in *current* scan mode re-checks a *baseline* scan's scope."""
    current_rank = _SCAN_MODE_RANK.get(current.strip().lower())
    baseline_rank = _SCAN_MODE_RANK.get(baseline.strip().lower())
    return current_rank is not None and baseline_rank is not None and current_rank >= baseline_rank


def _covers_targets(current: RunMeta, baseline: RunMeta) -> bool:
    """Whether *current* covers every recorded target in *baseline*."""
    return bool(baseline.tested_targets) and baseline.tested_targets <= current.tested_targets


def _targets_differ(baseline: RunMeta, current: RunMeta) -> bool:
    return baseline.tested_targets != current.tested_targets


def _narrowed_diff_scope(current: RunMeta, baseline: RunMeta) -> bool:
    """Whether *current* ran with an active diff scope *baseline* did not have."""
    return current.diff_scope_active and not baseline.diff_scope_active


def match_findings(
    baseline: list[FindingSnapshot],
    current: list[FindingSnapshot],
    *,
    match: MatchMode,
) -> tuple[list[DiffFinding], list[DiffFinding], list[DiffFinding]]:
    """Group findings by strict or class identity and pair the best matches.

    Strict mode pairs within each primary fingerprint group by normalized title,
    then pairs unique line-only moves by weakness, normalized title, first
    code file, method, and endpoint, requiring a matching first-location code
    snippet. Among the remaining findings, it retries
    without weakness in the key when each side has a unique candidate and
    their weaknesses match or one is missing.
    Class mode tries primary fingerprint, normalized title, then location within
    each class group, and pairs a lone remaining finding on each side.
    Two findings whose stored report targets are both known and differ never
    pair in any tier or mode.
    """
    unmatched_current, unmatched_baseline, matched_pairs = _match_snapshots(
        baseline,
        current,
        match=match,
    )
    new = [_new(item) for item in unmatched_current]
    fixed = [_fixed(item) for item in unmatched_baseline]
    still_present = [_still(before, after) for before, after in matched_pairs]
    return new, fixed, still_present


def _match_snapshots(
    baseline: list[FindingSnapshot],
    current: list[FindingSnapshot],
    *,
    match: MatchMode,
) -> tuple[
    list[FindingSnapshot],
    list[FindingSnapshot],
    list[tuple[FindingSnapshot, FindingSnapshot]],
]:
    baseline_groups = _group(baseline, match)
    current_groups = _group(current, match)
    unmatched_baseline: list[FindingSnapshot] = []
    unmatched_current: list[FindingSnapshot] = []
    matched_pairs: list[tuple[FindingSnapshot, FindingSnapshot]] = []
    for key in sorted(set(baseline_groups) | set(current_groups)):
        left = baseline_groups.get(key, [])
        right = current_groups.get(key, [])
        pairs, unmatched_left, unmatched_right = _pair_group(left, right, match)
        matched_pairs.extend(pairs)
        unmatched_baseline.extend(unmatched_left)
        unmatched_current.extend(unmatched_right)

    if match == "strict":
        moved, unmatched_baseline, unmatched_current = _pair_unique_moves(
            unmatched_baseline,
            unmatched_current,
            lambda item: item.move_key,
        )
        matched_pairs.extend(moved)
        moved_without_weakness, unmatched_baseline, unmatched_current = _pair_unique_moves(
            unmatched_baseline,
            unmatched_current,
            lambda item: item.move_key_without_weakness,
            allow_pair=lambda before, after: (
                not (before.weakness and after.weakness and before.weakness != after.weakness)
            ),
        )
        matched_pairs.extend(moved_without_weakness)
    return unmatched_current, unmatched_baseline, matched_pairs


def _index_by_key(
    items: list[FindingSnapshot],
    key_fn: Callable[[FindingSnapshot], Hashable | None],
) -> dict[Hashable, list[int]]:
    grouped: dict[Hashable, list[int]] = {}
    for index, item in enumerate(items):
        key = key_fn(item)
        if key is not None:
            grouped.setdefault(key, []).append(index)
    return grouped


def _match_move_bucket(
    unmatched_baseline: list[FindingSnapshot],
    unmatched_current: list[FindingSnapshot],
    left_indices: list[int],
    right_indices: list[int],
    *,
    allow_pair: Callable[[FindingSnapshot, FindingSnapshot], bool] | None = None,
) -> list[tuple[int, int]]:
    all_targets_known = all(unmatched_baseline[i].target is not None for i in left_indices) and all(
        unmatched_current[i].target is not None for i in right_indices
    )
    if all_targets_known:
        left_by_target: dict[str, list[int]] = {}
        for i in left_indices:
            target = unmatched_baseline[i].target
            if target is not None:
                left_by_target.setdefault(target, []).append(i)
        right_by_target: dict[str, list[int]] = {}
        for i in right_indices:
            target = unmatched_current[i].target
            if target is not None:
                right_by_target.setdefault(target, []).append(i)
        matched: list[tuple[int, int]] = []
        for target, l_idxs in left_by_target.items():
            r_idxs = right_by_target.get(target)
            if r_idxs is None or len(l_idxs) != 1 or len(r_idxs) != 1:
                continue
            before = unmatched_baseline[l_idxs[0]]
            after = unmatched_current[r_idxs[0]]
            if allow_pair is None or allow_pair(before, after):
                matched.append((l_idxs[0], r_idxs[0]))
        return matched

    if len(left_indices) != 1 or len(right_indices) != 1:
        return []
    before = unmatched_baseline[left_indices[0]]
    after = unmatched_current[right_indices[0]]
    if not _targets_compatible(before, after):
        return []
    if allow_pair is not None and not allow_pair(before, after):
        return []
    return [(left_indices[0], right_indices[0])]


def _pair_unique_moves(
    unmatched_baseline: list[FindingSnapshot],
    unmatched_current: list[FindingSnapshot],
    key_fn: Callable[[FindingSnapshot], Hashable | None],
    *,
    allow_pair: Callable[[FindingSnapshot, FindingSnapshot], bool] | None = None,
) -> tuple[
    list[tuple[FindingSnapshot, FindingSnapshot]],
    list[FindingSnapshot],
    list[FindingSnapshot],
]:
    baseline_by_key = _index_by_key(unmatched_baseline, key_fn)
    current_by_key = _index_by_key(unmatched_current, key_fn)

    pairs: list[tuple[FindingSnapshot, FindingSnapshot]] = []
    matched_baseline: set[int] = set()
    matched_current: set[int] = set()
    for key, left_indices in baseline_by_key.items():
        right_indices = current_by_key.get(key)
        if not right_indices:
            continue
        for left_idx, right_idx in _match_move_bucket(
            unmatched_baseline,
            unmatched_current,
            left_indices,
            right_indices,
            allow_pair=allow_pair,
        ):
            pairs.append((unmatched_baseline[left_idx], unmatched_current[right_idx]))
            matched_baseline.add(left_idx)
            matched_current.add(right_idx)

    remaining_baseline = [
        item for index, item in enumerate(unmatched_baseline) if index not in matched_baseline
    ]
    remaining_current = [
        item for index, item in enumerate(unmatched_current) if index not in matched_current
    ]
    return pairs, remaining_baseline, remaining_current


def _looks_like_path(spec: str, expanded: Path) -> bool:
    if expanded.is_absolute():
        return True
    return spec.startswith(("~", ".", "/", "\\")) or "/" in spec or "\\" in spec


def _snapshot(report: dict[str, Any], target_aliases: dict[str, str]) -> FindingSnapshot:
    fingerprints = fingerprints_for_finding(report)
    locations, _ = _build_physical_locations(report.get("code_locations"))
    title = str(report.get("title") or "Untitled")
    weakness = _weakness_id(report)
    target = _normalize_target(report.get("target"))
    move_key = None
    move_key_without_weakness = None
    if locations:
        physical_location = locations[0]["physicalLocation"]
        snippet = " ".join(physical_location["region"].get("snippet", {}).get("text", "").split())
        if snippet:
            uri = physical_location["artifactLocation"]["uri"]
            method = str(report.get("method") or "").strip().upper()
            endpoint = str(report.get("endpoint") or "").strip()
            move_key_without_weakness = (_normalized_title(title), uri, method, endpoint, snippet)
            move_key = json.dumps([weakness, *move_key_without_weakness])
    return FindingSnapshot(
        id=str(report.get("id") or ""),
        title=title,
        severity=str(report.get("severity") or "").strip().lower() or "unknown",
        location=_location(report),
        primary=fingerprints.primary,
        class_hash=fingerprints.vuln_class,
        move_key=move_key,
        move_key_without_weakness=move_key_without_weakness,
        weakness=weakness,
        target=target_aliases.get(target, target) if target is not None else None,
    )


def _finding_objects(value: object, findings_path: Path) -> list[dict[str, Any]]:
    """Return the top-level findings list, or raise if the document is damaged."""
    if not isinstance(value, list):
        message = f"vulnerabilities.json at {findings_path} is not a list"
        raise DiffError(message)
    findings: list[dict[str, Any]] = []
    for index, item in enumerate(cast("list[object]", value)):
        if not isinstance(item, dict):
            message = (
                f"vulnerabilities.json at {findings_path} contains a non-object "
                f"entry at index {index}"
            )
            raise DiffError(message)
        findings.append(cast("dict[str, Any]", item))
    return findings


def _json_objects(value: object) -> list[dict[str, Any]] | None:
    if not isinstance(value, list):
        return None
    return [
        cast("dict[str, Any]", item)
        for item in cast("list[object]", value)
        if isinstance(item, dict)
    ]


def _location(report: dict[str, Any]) -> str:
    locations = _json_objects(report.get("code_locations"))
    if locations:
        for location in locations:
            file_path = location.get("file")
            if not isinstance(file_path, str) or not file_path:
                continue
            line = location.get("start_line")
            if type(line) is int and line >= 1:
                return f"{file_path}:{line}"
            return file_path
    endpoint = str(report.get("endpoint") or "").strip()
    method = str(report.get("method") or "").strip()
    if endpoint:
        redacted_endpoint = _redact_target(endpoint)
        return f"{method} {redacted_endpoint}" if method else redacted_endpoint
    target = str(report.get("target") or "").strip()
    return _redact_target(target) if target else "-"


def _meta(run_dir: Path, record: dict[str, Any]) -> RunMeta:
    raw_targets, tested_targets = _extract_targets(record)
    coverage_complete, coverage_gap_kinds = _coverage_record(run_dir)
    return RunMeta(
        coverage_complete=coverage_complete,
        coverage_gap_kinds=coverage_gap_kinds,
        name=str(record.get("run_name") or run_dir.name),
        path=str(run_dir),
        started_at=str(record.get("start_time") or ""),
        ended_at=str(record.get("end_time") or ""),
        scan_mode=str(record.get("scan_mode") or "").strip(),
        targets=[_redact_target(target) for target in raw_targets],
        status=str(record.get("status") or ""),
        raw_targets=raw_targets,
        tested_targets=tested_targets,
        diff_scope_active=_diff_scope_active(record),
        withdrawn_titles=Counter(
            _normalized_title(str(entry.get("title") or ""))
            for entry in _json_objects(record.get("deleted_vulnerability_reports")) or []
            if entry.get("title")
        ),
    )


def _coverage_record(run_dir: Path) -> tuple[bool | None, tuple[str, ...]]:
    """Read the completeness flag and the unexamined-work gaps from ``coverage.json``.

    The producer keeps the two apart: ``completeness.complete`` goes false
    only when a run stopped short, while its ``gaps`` list names unexamined
    work the flag stays true through. Either one makes a re-test incomplete
    here. Returns ``(complete, gap_kinds)``, both empty when the run saved no
    readable coverage record.
    """
    try:
        document = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, ()
    if not isinstance(document, dict):
        return None, ()
    completeness = document.get("completeness")
    complete = completeness.get("complete") if isinstance(completeness, dict) else None
    gap_kinds: set[str] = set()
    for gap in _json_objects(document.get("gaps")) or []:
        kind = gap.get("kind")
        if isinstance(kind, str) and kind in _UNEXAMINED_WORK_GAP_KINDS:
            gap_kinds.add(kind)
    return (complete if isinstance(complete, bool) else None), tuple(sorted(gap_kinds))


def _is_secret_username(username: str) -> bool:
    return username.startswith(_TOKEN_PREFIXES) or bool(
        re.fullmatch(r"[A-Za-z0-9_.-]{20,}", username)
    )


def _redact_target(value: str, *, depth: int = 0) -> str:
    try:
        parts = urlsplit(value)
        if not parts.scheme or not parts.netloc:
            return value

        netloc = parts.netloc
        _, _, host = netloc.rpartition("@")
        username = parts.username
        if parts.password is not None:
            display_user = "***" if username and _is_secret_username(username) else (username or "")
            netloc = f"{display_user}:***@{host}"
        elif username and _is_secret_username(username):
            netloc = f"***@{host}"

        query = _redact_target_pairs(parts.query, depth)
        fragment = (
            _redact_target_pairs(parts.fragment, depth) if "=" in parts.fragment else parts.fragment
        )
        if netloc == parts.netloc and query == parts.query and fragment == parts.fragment:
            return value
        return urlunsplit(parts._replace(netloc=netloc, query=query, fragment=fragment))
    except ValueError:
        return value


def _redact_target_pairs(component: str, depth: int) -> str:
    pairs = parse_qsl(component, keep_blank_values=True)
    redacted = []
    for key, value in pairs:
        if key.casefold() in _SENSITIVE_QUERY_KEYS:
            display_value = "***"
        elif depth < 3:
            display_value = _redact_target(value, depth=depth + 1)
        else:
            display_value = value
        redacted.append((key, display_value))
    return urlencode(redacted, safe="*") if redacted != pairs else component


def _normalize_target(value: object) -> str | None:
    """Canonicalize unredacted target identity for internal comparison.

    Normalizes cosmetic differences (surrounding whitespace, scheme and host
    case, default HTTP/HTTPS ports, trailing slashes) while preserving
    credentials, query parameters, and fragments unredacted so distinct
    authenticated targets never collapse together. Never expose this value
    in output.
    """
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        parts = None
    if parts is not None and parts.scheme and parts.netloc:
        scheme = parts.scheme.lower()
        netloc = _normalize_netloc(parts.netloc, scheme)
        path = parts.path.rstrip("/")
        return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))

    trimmed = raw.rstrip("/") or raw
    if _BARE_HOST_RE.fullmatch(trimmed):
        return trimmed.lower()
    scp_match = _SCP_REPO_RE.fullmatch(trimmed)
    if scp_match:
        user, host, path = scp_match.groups()
        return f"{user}@{host.lower()}:{path}"
    return trimmed


def _normalize_netloc(netloc: str, scheme: str) -> str:
    userinfo, sep, hostport = netloc.rpartition("@")
    if hostport.startswith("["):
        bracket_end = hostport.find("]")
        if bracket_end == -1:
            return netloc
        host = hostport[: bracket_end + 1].lower()
        port = hostport[bracket_end + 1 :]
    else:
        host_raw, colon, port_raw = hostport.partition(":")
        host = host_raw.lower()
        port = f":{port_raw}" if colon else ""
    if (
        port == ":"
        or (scheme == "http" and port == ":80")
        or (scheme == "https" and port == ":443")
    ):
        port = ""
    return f"{userinfo}{sep}{host}{port}"


def _target_detail_value(entry: dict[str, Any]) -> str | None:
    details = entry.get("details")
    if not isinstance(details, dict):
        return None
    target_type = entry.get("type")
    if isinstance(target_type, str) and target_type in _TARGET_DETAIL_KEYS:
        value = details.get(_TARGET_DETAIL_KEYS[target_type])
        if isinstance(value, str) and value.strip():
            return value
    for key in _TARGET_DETAIL_KEYS.values():
        value = details.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _scanned_identity(entry: dict[str, Any]) -> str | None:
    """Identify a target entry by what the scan resolved it to.

    The text the user typed is not an identity: ``openapi.json`` names a
    different file in each directory. A collection fetched from Postman is
    identified by its collection and environment ids, because its staged file
    path is the same for every environment. The typed text is used only when
    the entry has no resolved value.

    An API spec also carries the base URLs it resolved to, because the same
    file or collection can point at another host after an edit.
    """
    raw_details = entry.get("details")
    details = raw_details if isinstance(raw_details, dict) else {}
    if details.get("collection_uid"):
        environment = details.get("environment_uid") or ""
        identity: str | None = f"postman://{details['collection_uid']}?env={environment}"
    else:
        identity = _normalize_target(_target_detail_value(entry)) or _normalize_target(
            entry.get("original")
        )
    base_urls = details.get("base_urls")
    if identity is None or not isinstance(base_urls, list):
        return identity
    hosts = sorted({url for url in map(_normalize_target, base_urls) if url is not None})
    return "\n".join([identity, *hosts])


def _extract_targets(record: dict[str, Any]) -> tuple[list[str], frozenset[str]]:
    raw_targets: list[str] = []
    tested: set[str] = set()
    for entry in _json_objects(record.get("targets_info")) or []:
        original = entry.get("original")
        raw_original = original if isinstance(original, str) and original.strip() else None
        raw = raw_original or _target_detail_value(entry)
        if raw:
            raw_targets.append(raw)
        identity = _scanned_identity(entry)
        if identity is not None:
            tested.add(identity)
    return raw_targets, frozenset(tested)


def _target_aliases(record: dict[str, Any]) -> dict[str, str]:
    """Map each spelling of a scanned target to the form the scan used.

    A finding may name ``example.com`` where the run scanned
    ``https://example.com``. A spelling that fits two scanned targets maps to
    neither.
    """
    candidates: dict[str, set[str]] = {}
    for entry in _json_objects(record.get("targets_info")) or []:
        scanned = _scanned_identity(entry)
        if scanned is None:
            continue
        spellings = {
            scanned,
            _normalize_target(entry.get("original")),
            _normalize_target(_target_detail_value(entry)),
        }
        if _BARE_HOST_URL_RE.fullmatch(scanned):
            spellings.add(urlsplit(scanned).netloc)
        for spelling in spellings:
            if spelling is not None:
                candidates.setdefault(spelling, set()).add(scanned)
    return {
        spelling: next(iter(scanned))
        for spelling, scanned in candidates.items()
        if len(scanned) == 1
    }


def _diff_scope_active(record: dict[str, Any]) -> bool:
    """Whether ``diff_scope.active`` was true in ``run.json``."""
    diff_scope = record.get("diff_scope")
    return bool(isinstance(diff_scope, dict) and diff_scope.get("active"))


def _identity_key(finding: FindingSnapshot, match: MatchMode) -> str:
    if match == "class" and finding.class_hash:
        return f"class:{finding.class_hash}"
    if finding.primary:
        return f"primary:{finding.primary}"
    return "unanchored"


def _group(
    findings: list[FindingSnapshot],
    match: MatchMode,
) -> dict[str, list[FindingSnapshot]]:
    groups: dict[str, list[FindingSnapshot]] = {}
    for finding in findings:
        groups.setdefault(_identity_key(finding, match), []).append(finding)
    return groups


def _normalized_title(title: str) -> str:
    return " ".join(title.split()).casefold()


def _targets_compatible(before: FindingSnapshot, after: FindingSnapshot) -> bool:
    return before.target is None or after.target is None or before.target == after.target


def _pair_exact_target_tier(
    left: list[FindingSnapshot],
    right: list[FindingSnapshot],
    tier_key: Callable[[FindingSnapshot], str | None],
) -> tuple[
    list[tuple[FindingSnapshot, FindingSnapshot]],
    list[FindingSnapshot],
    list[FindingSnapshot],
]:
    candidates: dict[tuple[str, str], deque[int]] = {}
    for index, item in enumerate(right):
        if item.target is None:
            continue
        key = tier_key(item)
        if key is not None:
            candidates.setdefault((key, item.target), deque()).append(index)

    pairs: list[tuple[FindingSnapshot, FindingSnapshot]] = []
    unmatched_left: list[FindingSnapshot] = []
    matched_right: set[int] = set()
    for item in left:
        if item.target is None:
            unmatched_left.append(item)
            continue
        key = tier_key(item)
        matches = candidates.get((key, item.target)) if key is not None else None
        if matches:
            index = matches.popleft()
            pairs.append((item, right[index]))
            matched_right.add(index)
        else:
            unmatched_left.append(item)
    unmatched_right = [item for index, item in enumerate(right) if index not in matched_right]
    return pairs, unmatched_left, unmatched_right


def _pair_by_target_presence(
    left: list[FindingSnapshot],
    right: list[FindingSnapshot],
    tier_key: Callable[[FindingSnapshot], str | None],
    *,
    left_has_target: bool,
    right_has_target: bool,
) -> tuple[
    list[tuple[FindingSnapshot, FindingSnapshot]],
    list[FindingSnapshot],
    list[FindingSnapshot],
]:
    candidates: dict[str, deque[int]] = {}
    for index, item in enumerate(right):
        if (item.target is not None) is not right_has_target:
            continue
        key = tier_key(item)
        if key is not None:
            candidates.setdefault(key, deque()).append(index)

    pairs: list[tuple[FindingSnapshot, FindingSnapshot]] = []
    unmatched_left: list[FindingSnapshot] = []
    matched_right: set[int] = set()
    for item in left:
        if (item.target is not None) is not left_has_target:
            unmatched_left.append(item)
            continue
        key = tier_key(item)
        matches = candidates.get(key) if key is not None else None
        if matches:
            index = matches.popleft()
            pairs.append((item, right[index]))
            matched_right.add(index)
        else:
            unmatched_left.append(item)
    unmatched_right = [item for index, item in enumerate(right) if index not in matched_right]
    return pairs, unmatched_left, unmatched_right


def _pair_group(
    left: list[FindingSnapshot],
    right: list[FindingSnapshot],
    match: MatchMode,
) -> tuple[
    list[tuple[FindingSnapshot, FindingSnapshot]],
    list[FindingSnapshot],
    list[FindingSnapshot],
]:
    def sort_key(item: FindingSnapshot) -> tuple[str, str, str, str, str, str]:
        return (
            item.primary or "",
            item.title,
            item.location,
            item.target or "",
            item.severity,
            item.id,
        )

    left = sorted(left, key=sort_key)
    right = sorted(right, key=sort_key)
    pairs: list[tuple[FindingSnapshot, FindingSnapshot]] = []
    tiers: list[Callable[[FindingSnapshot], str | None]] = [
        lambda item: _normalized_title(item.title),
    ]
    # Strict mode never pairs two different titles on a shared location: a
    # new finding at the same code line as a fixed one must stay new.
    if match == "class":
        tiers.insert(0, lambda item: item.primary)
        tiers.append(lambda item: item.location if item.location != "-" else None)
    for tier_key in tiers:
        # Pair identical known targets first, then allow pairings where at
        # least one side has no target. Two differing known targets never pair.
        matched, left, right = _pair_exact_target_tier(left, right, tier_key)
        pairs.extend(matched)
        for left_has_target, right_has_target in (
            (True, False),
            (False, True),
            (False, False),
        ):
            matched, left, right = _pair_by_target_presence(
                left,
                right,
                tier_key,
                left_has_target=left_has_target,
                right_has_target=right_has_target,
            )
            pairs.extend(matched)

    if match == "class" and len(left) == len(right) == 1 and _targets_compatible(left[0], right[0]):
        pairs.append((left[0], right[0]))
        return pairs, [], []
    return pairs, left, right


def _new(finding: FindingSnapshot) -> DiffFinding:
    return DiffFinding(
        title=finding.title,
        location=finding.location,
        severity=finding.severity,
        id_baseline=None,
        id_current=finding.id,
        severity_baseline=None,
        severity_current=finding.severity,
        location_baseline=None,
        location_current=finding.location,
    )


def _fixed(finding: FindingSnapshot) -> DiffFinding:
    return DiffFinding(
        title=finding.title,
        location=finding.location,
        severity=finding.severity,
        id_baseline=finding.id,
        id_current=None,
        severity_baseline=finding.severity,
        severity_current=None,
        location_baseline=finding.location,
        location_current=None,
    )


def _still(baseline: FindingSnapshot, current: FindingSnapshot) -> DiffFinding:
    return DiffFinding(
        title=current.title,
        location=current.location,
        severity=current.severity,
        id_baseline=baseline.id,
        id_current=current.id,
        severity_baseline=baseline.severity,
        severity_current=current.severity,
        location_baseline=baseline.location,
        location_current=current.location,
    )


def _sort_findings(findings: list[DiffFinding]) -> list[DiffFinding]:
    return sorted(
        findings,
        key=lambda item: (
            _SEVERITY_RANK.get(item.severity, len(_SEVERITY_RANK)),
            item.title.lower(),
            item.location.lower(),
            item.id_current or item.id_baseline or "",
        ),
    )


def _coverage_incomplete(meta: RunMeta) -> str:
    """Why a completed run's own coverage record speaks against trusting its absences.

    The record can say it two ways, and both are named when both apply:
    ``completeness.complete`` false means the run stopped short, and its
    ``gaps`` list names the kinds of work the scan never examined.
    """
    reasons: list[str] = []
    if meta.coverage_complete is False:
        reasons.append("marks it incomplete")
    if meta.coverage_gap_kinds:
        reasons.append(f"reports unexamined work ({', '.join(meta.coverage_gap_kinds)})")
    return f"run '{meta.name}' completed but its coverage record {' and '.join(reasons)}"


def _warnings(baseline: RunMeta, current: RunMeta) -> list[str]:
    warnings: list[str] = []
    if not current.completed:
        status = current.status or "unknown"
        warnings.append(
            f"run '{current.name}' is not completed (status: {status}); "
            "findings missing from this run are not re-checked, not fixed"
        )
    elif current.coverage_partial:
        warnings.append(
            f"{_coverage_incomplete(current)}; "
            "findings missing from this run are not re-checked, not fixed"
        )
    if not baseline.completed:
        status = baseline.status or "unknown"
        warnings.append(f"run '{baseline.name}' is not completed (status: {status})")
    elif baseline.coverage_partial:
        warnings.append(_coverage_incomplete(baseline))
    if _targets_differ(baseline, current):
        warnings.append(
            "targets differ "
            f"({_format_targets(baseline.targets)} vs {_format_targets(current.targets)})"
        )
    if _narrowed_diff_scope(current, baseline):
        warnings.append(
            f"run '{current.name}' was diff-scoped while baseline '{baseline.name}' was not; "
            "findings missing from this run are not re-checked, not fixed"
        )
    if baseline.scan_mode != current.scan_mode:
        warnings.append(
            "scan modes differ "
            f"({baseline.scan_mode or 'unknown'} vs {current.scan_mode or 'unknown'})"
        )
    return warnings


def _format_targets(targets: list[str]) -> str:
    if not targets:
        return "none"
    if len(targets) == 1:
        return targets[0]
    return f"{targets[0]} +{len(targets) - 1} more"


def dumps_diff(diff: RunDiff) -> str:
    """Stable JSON document for ``--json``."""
    return json.dumps(diff.to_json(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
