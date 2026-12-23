"""Fixed checks: standard tests that run in every scan without an agent or a model."""

from strix.core.checks.run import (
    CHECK_PLANS,
    DEFAULT_CHECK_PLAN,
    FixedChecks,
    current_checks,
    fixed_checks_wanted,
    set_current_checks,
)


__all__ = [
    "CHECK_PLANS",
    "DEFAULT_CHECK_PLAN",
    "FixedChecks",
    "current_checks",
    "fixed_checks_wanted",
    "set_current_checks",
]
