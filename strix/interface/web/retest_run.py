"""Re-test the findings of a stored scan from the start page.

The texts of the findings become part of what the agents are told, so only a scan that
amberowl started here is offered, and the page shows its findings before the start.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.paths import current_folder
from strix.core.retest import (
    RetestSource,
    as_list,
    load_retest_source,
    summarize_retest_findings,
)
from strix.core.secrets_vault import get_vault
from strix.interface.web.continue_run import own_run


if TYPE_CHECKING:
    from collections.abc import Iterable

_FINDINGS = "vulnerabilities.json"


def _loaded(name: str) -> tuple[RetestSource, dict[str, Any]]:
    run_dir, record = own_run(name, "re-test it in the terminal with --retest <its folder>")
    findings = Path.cwd().resolve() / run_dir / _FINDINGS
    if findings.resolve() != findings:
        raise ValueError("The findings of this scan are a link to another place")
    if not findings.is_file():
        raise ValueError("This scan has no findings to re-test")
    return load_retest_source(run_dir), record


def _digest(source: RetestSource) -> str:
    text = json.dumps(source.findings, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def source_of(name: str, shown: str) -> RetestSource:
    """The findings of a stored scan, if they are still those that the page showed."""
    source = _loaded(name)[0]
    if _digest(source) != shown:
        raise ValueError("The findings changed since this page showed them. Reload it")
    return source


def describe_retest(name: str) -> dict[str, Any]:
    """The findings to re-test, and what the page takes over from the earlier scan."""
    # Before the scan is read: a change in between must not go unnoticed at the start.
    folder = current_folder()
    source, record = _loaded(name)
    vault = get_vault()

    def texts(values: Iterable[Any]) -> list[str]:
        return [vault.mask(str(value)) for value in values if value]

    rate = record.get("rate_limit")
    return {
        "name": name,
        "folder": folder,
        "findings": [
            # All that the root agent is told right away.
            {field: vault.mask(text) for field, text in finding.items()}
            for finding in summarize_retest_findings(source.findings)
        ],
        "digest": _digest(source),
        "has_checks": source.checks is not None,
        "targets": texts(source.targets),
        "hard_scope": bool(record.get("hard_scope")),
        "scope_allow": texts(as_list(record.get("scope_allow"))),
        "scope_passage": texts(as_list(record.get("scope_passage"))),
        "rate_limit": rate if isinstance(rate, int | float) and rate > 0 else None,
        "had_accounts": bool(as_list(record.get("auth_profile_paths"))),
        "had_secrets": bool(as_list(record.get("secret_specs"))),
    }


__all__ = ["describe_retest", "source_of"]
