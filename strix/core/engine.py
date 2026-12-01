"""The seam between Strix's agent loop and the backend that runs one cycle.

``execution._run_cycle`` hands each cycle to an :class:`AgentEngine` and consumes the
:class:`RunStream` it returns. :class:`SdkEngine` is today's behaviour, verbatim
(``Runner.run_streamed``); the Claude Code engine
(:mod:`strix.llm.claude_code.engine`) returns a stream object that duck-types the
same subset of ``RunResultStreaming``. Design: docs/design/claude-code-backend.md §8.2.

The engine travels in the agent's context dict under :data:`ENGINE_KEY`, so child
agents (whose context is a shallow copy of the parent's) use the same engine.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from agents import Runner

from strix.core.sessions import open_agent_session


if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

    from agents import RunConfig
    from agents.items import RunItem, TResponseInputItem
    from agents.lifecycle import RunHooks
    from agents.memory import Session, SQLiteSession


__all__ = [
    "ENGINE_KEY",
    "SDK_ENGINE",
    "AgentEngine",
    "CancelMode",
    "RunStream",
    "SdkEngine",
    "engine_from_context",
]

ENGINE_KEY = "agent_engine"

CancelMode = Literal["immediate", "after_turn"]


@runtime_checkable
class RunStream(Protocol):
    """The subset of ``RunResultStreaming`` Strix uses."""

    @property
    def run_loop_exception(self) -> BaseException | None: ...

    @property
    def new_items(self) -> list[RunItem]: ...

    @property
    def final_output(self) -> Any: ...

    def stream_events(self) -> AsyncIterator[Any]: ...

    def cancel(self, mode: CancelMode = "immediate") -> None: ...

    def to_input_list(self) -> list[TResponseInputItem]: ...


class AgentEngine(Protocol):
    """Runs one agent cycle and owns any per-agent backend resources."""

    name: str
    supports_strix_compaction: bool
    """Gates Strix's own session compaction, image budget and image scrub. An engine
    whose model context is not the Strix session (Claude Code) sets this False."""

    def open_session(self, agent_id: str, db_path: Path) -> SQLiteSession: ...

    def run_streamed(
        self,
        agent: Any,
        *,
        input: Any,  # noqa: A002 - mirrors Runner.run_streamed
        run_config: RunConfig,
        context: dict[str, Any],
        max_turns: int,
        session: Session | None,
        hooks: RunHooks[dict[str, Any]] | None,
    ) -> RunStream: ...

    async def release(self, agent_id: str) -> None:
        """The agent's loop ended; free what it holds (it may be started again)."""

    async def aclose(self) -> None:
        """Scan teardown: free everything."""


class SdkEngine:
    """openai-agents ``Runner``: the behaviour of every non-Claude-Code route."""

    name = "sdk"
    supports_strix_compaction = True

    def open_session(self, agent_id: str, db_path: Path) -> SQLiteSession:
        return open_agent_session(agent_id, db_path)

    def run_streamed(
        self,
        agent: Any,
        *,
        input: Any,  # noqa: A002
        run_config: RunConfig,
        context: dict[str, Any],
        max_turns: int,
        session: Session | None,
        hooks: RunHooks[dict[str, Any]] | None,
    ) -> RunStream:
        return Runner.run_streamed(
            agent,
            input=input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            session=session,
            hooks=hooks,
        )

    async def release(self, agent_id: str) -> None:  # noqa: ARG002 - nothing per agent
        return None

    async def aclose(self) -> None:
        return None


SDK_ENGINE = SdkEngine()


def engine_from_context(context: dict[str, Any]) -> AgentEngine:
    """The engine an agent runs on: ``context[ENGINE_KEY]``, else the SDK engine."""
    engine = context.get(ENGINE_KEY)
    return engine if engine is not None else SDK_ENGINE
