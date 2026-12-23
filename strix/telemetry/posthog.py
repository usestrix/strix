# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
from typing import TYPE_CHECKING, Any

from strix.skills import get_loaded_skill_names
from strix.telemetry._common import (
    base_props,
    exception_props,
    get_scan_phase,
    is_first_run,
)


if TYPE_CHECKING:
    from strix.report.state import ReportState


def _send(event: str, properties: dict[str, Any]) -> bool:  # noqa: ARG001
    """Send nothing: amberowl has no usage statistics and no server that takes them.

    The callers stay, so upstream changes to them still merge.
    """
    return False


def start(
    model: str | None,
    scan_mode: str | None,
    is_whitebox: bool,
    interactive: bool,
    has_instructions: bool,
    auth_mode: str | None = None,
) -> None:
    _send(
        "scan_started",
        {
            **base_props(),
            "model": model or "unknown",
            "auth_mode": auth_mode or "api_key",
            "scan_mode": scan_mode or "unknown",
            "scan_type": "whitebox" if is_whitebox else "blackbox",
            "interactive": interactive,
            "has_instructions": has_instructions,
            "first_run": is_first_run(),
        },
    )


def finding(severity: str, cwe: str | None = None, is_cve: bool = False) -> None:
    _send(
        "finding_reported",
        {
            **base_props(),
            "severity": severity.lower(),
            "cwe": (cwe or "").strip().lower() or "unknown",
            "is_cve": is_cve,
        },
    )


def end(report_state: "ReportState", exit_reason: str = "completed") -> None:
    if report_state.posthog_scan_ended_sent:
        return
    if report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = exit_reason

    vulnerabilities_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in report_state.vulnerability_reports:
        sev = v.get("severity", "info").lower()
        if sev in vulnerabilities_counts:
            vulnerabilities_counts[sev] += 1

    duration = report_state.get_process_duration_seconds()

    llm_props: dict[str, int | float] = {}
    try:
        usage = report_state.get_process_llm_usage()
        if isinstance(usage, dict):
            llm_props = {
                "llm_requests": int(usage.get("requests") or 0),
                "llm_input_tokens": int(usage.get("input_tokens") or 0),
                "llm_output_tokens": int(usage.get("output_tokens") or 0),
                "llm_tokens": int(usage.get("total_tokens") or 0),
                "llm_cost": float(usage.get("cost") or 0.0),
            }
    except (TypeError, ValueError, AttributeError):
        pass
    providers = report_state.get_process_llm_providers()

    report_state.posthog_scan_ended_sent = _send(
        "scan_ended",
        {
            **base_props(),
            "auth_mode": report_state.run_record.get("auth_mode") or "api_key",
            "exit_reason": report_state.scan_ended_exit_reason,
            "duration_seconds": round(duration),
            "vulnerabilities_total": len(report_state.vulnerability_reports),
            **{f"vulnerabilities_{k}": v for k, v in vulnerabilities_counts.items()},
            **llm_props,
            **({"llm_providers": providers} if providers else {}),
            "skills": get_loaded_skill_names(),
        },
    )


def viewer_opened(source: str, live: bool) -> None:
    _send(
        "viewer_opened",
        {
            **base_props(),
            "source": source,
            "live": live,
        },
    )


def viewer_agent_steered() -> None:
    _send("viewer_agent_steered", {**base_props()})


def error(error_type: str, exc: BaseException | None = None) -> None:
    props: dict[str, Any] = {
        **base_props(),
        "error_type": error_type,
        "phase": get_scan_phase(),
    }
    if exc is not None:
        props.update(exception_props(exc))
    _send("error", props)
