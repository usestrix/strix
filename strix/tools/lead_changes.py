"""One number that changes whenever a stored lead or its coverage row may have changed.

``diff_replay``, ``probe_anomalies`` and the coverage ledger keep their results
in memory and tell nobody. The web GUI compares this number instead of all of
their entries on every update.
"""

from __future__ import annotations

import itertools


_numbers = itertools.count(1)
_current = 0


def leads_changed() -> None:
    """Call under the lock of the store that changes, so a reader never misses it."""
    global _current  # noqa: PLW0603
    _current = next(_numbers)


def leads_version() -> int:
    return _current
