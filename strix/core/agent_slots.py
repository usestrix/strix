"""Bound how many sub-agents work at once, so their contexts stay in the prompt cache.

A local inference server keeps only a few long conversations cached. When more
agents than that take turns, each one evicts the others and every turn pays for
its whole history again. A sub-agent therefore holds a slot from its first turn
until it ends, and the next one starts when a slot frees up: agents run to
completion instead of round-robin.

An agent that waits for other agents gives its slot back, so a parent can never
block the child it is waiting for. It takes a slot again before its next model
call, ahead of agents that have not started, because its context may still be
cached. The root agent never needs a slot.
"""

from __future__ import annotations

import asyncio
import heapq
import itertools
import logging


logger = logging.getLogger(__name__)

# Lower goes first: work already started, then work a running sub-agent asked
# for (finish a subtree before opening the next one), then everything else.
_RETURNING, _NESTED, _NEW = range(3)


class AgentSlots:
    """Slots for running sub-agents; a ``limit`` of 0 is unlimited."""

    def __init__(self, limit: int = 0, *, max_queued: int = 0) -> None:
        self.limit = limit
        self.max_queued = max_queued
        self._holders: set[str] = set()
        self._started: set[str] = set()
        self._withdrawn: set[str] = set()
        self._waiters: dict[str, asyncio.Future[bool]] = {}
        self._order: list[tuple[int, int, str]] = []
        self._sequence = itertools.count()

    @property
    def enabled(self) -> bool:
        return self.limit > 0

    @property
    def active(self) -> int:
        return len(self._holders)

    @property
    def queue_full(self) -> bool:
        """Whether enough agents that never started are already waiting."""
        return self.enabled and 0 < self.max_queued <= len(self.queued())

    def queued(self) -> list[str]:
        """Agents that have not started yet, in the order they will start."""
        return [
            agent_id
            for _, _, agent_id in sorted(self._order)
            if agent_id in self._waiters and agent_id not in self._started
        ]

    async def acquire(self, agent_id: str, *, nested: bool = False) -> bool:
        """Wait for a slot; False when the agent was stopped before it got one."""
        if not self.enabled or agent_id in self._holders:
            return True
        if agent_id in self._withdrawn:
            return False
        if len(self._holders) < self.limit and not self._waiters:
            self._grant(agent_id)
            return True
        rank = _RETURNING if agent_id in self._started else _NESTED if nested else _NEW
        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self._waiters[agent_id] = future
        heapq.heappush(self._order, (rank, next(self._sequence), agent_id))
        logger.info(
            "agent.slot %s queued (%d running, %d waiting)",
            agent_id,
            len(self._holders),
            len(self._waiters),
        )
        self._hand_out()
        try:
            return await future
        except asyncio.CancelledError:
            # The grant may have landed in the same loop tick as the cancellation.
            self.release(agent_id)
            raise
        finally:
            if self._waiters.get(agent_id) is future:
                del self._waiters[agent_id]
                self._order = [entry for entry in self._order if entry[2] != agent_id]
                heapq.heapify(self._order)

    def release(self, agent_id: str) -> None:
        """Give the slot back; a no-op for an agent that holds none."""
        if agent_id in self._holders:
            self._holders.discard(agent_id)
            logger.info("agent.slot %s released", agent_id)
            self._hand_out()

    def withdraw(self, agent_id: str) -> None:
        """Drop a stopped agent that is still waiting for its first slot."""
        if agent_id in self._started:
            return
        self._withdrawn.add(agent_id)
        future = self._waiters.get(agent_id)
        if future is not None and not future.done():
            future.set_result(False)

    def _grant(self, agent_id: str) -> None:
        self._holders.add(agent_id)
        self._started.add(agent_id)
        logger.info("agent.slot %s granted (%d/%d)", agent_id, len(self._holders), self.limit)

    def _hand_out(self) -> None:
        while self._order and len(self._holders) < self.limit:
            _, _, agent_id = heapq.heappop(self._order)
            future = self._waiters.pop(agent_id, None)
            if future is None or future.done():
                continue
            self._grant(agent_id)
            future.set_result(True)
