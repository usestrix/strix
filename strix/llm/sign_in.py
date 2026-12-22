"""Wait inside a tool until the operator has signed in to the model provider again.

The agent loop parks an agent whose own model call fails. Tools call a model as
well (the approval judge, the duplicate check), and giving up there would block a
legitimate action or file a finding unchecked.
"""

from __future__ import annotations

import asyncio
import contextlib
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any

from agents.tool import FunctionTool, default_tool_timeout_error_message

from strix.llm.provider_errors import SignInLoss, classify_sign_in_loss


if TYPE_CHECKING:
    from strix.core.agents import AgentCoordinator

# The agent this task works for, in a scan somebody can sign in for. A headless
# scan leaves it empty and keeps retrying, because nobody could tell it to go on.
waiting_agent: ContextVar[tuple[AgentCoordinator, str] | None] = ContextVar(
    "waiting_agent", default=None
)
_deadline: ContextVar[asyncio.Timeout | None] = ContextVar("tool_deadline", default=None)


def sign_in_pause(error: BaseException) -> SignInLoss | None:
    """The lost sign-in ``error`` should pause the scan for, or None."""
    return classify_sign_in_loss(error) if waiting_agent.get() else None


def current_epoch() -> int:
    """Read before a model call and hand to ``wait_for_sign_in`` if it fails."""
    agent = waiting_agent.get()
    return agent[0].resume_epoch if agent else 0


async def wait_for_sign_in(error: BaseException, *, seen_epoch: int) -> bool:
    """Whether to repeat the failed call. Waits as long as it takes, off the tool's clock."""
    agent, lost = waiting_agent.get(), sign_in_pause(error)
    if agent is None or lost is None:
        return False
    coordinator, agent_id = agent
    deadline, loop = _deadline.get(), asyncio.get_running_loop()
    ends = deadline.when() if deadline is not None else None
    if deadline is None or ends is None or deadline.expired():
        return await coordinator.wait_for_sign_in(agent_id, lost, seen_epoch=seen_epoch)
    remaining = ends - loop.time()
    deadline.reschedule(None)
    try:
        return await coordinator.wait_for_sign_in(agent_id, lost, seen_epoch=seen_epoch)
    finally:
        # Refused once the tool itself has ended.
        with contextlib.suppress(RuntimeError):
            deadline.reschedule(loop.time() + remaining)


def deadline_stops_for_sign_in(tool: FunctionTool) -> FunctionTool:
    """Keep the tool's time limit, but do not count the wait for a sign-in."""
    seconds, invoke_tool = tool.timeout_seconds, tool.on_invoke_tool
    if seconds is None:
        return tool
    tool.timeout_seconds = None

    async def invoke(ctx: Any, raw_input: str) -> Any:
        deadline = asyncio.timeout(seconds)
        token = _deadline.set(deadline)
        try:
            async with deadline:
                return await invoke_tool(ctx, raw_input)
        except TimeoutError:
            if not deadline.expired():
                raise
            return default_tool_timeout_error_message(tool_name=tool.name, timeout_seconds=seconds)
        finally:
            _deadline.reset(token)

    tool.on_invoke_tool = invoke
    return tool
