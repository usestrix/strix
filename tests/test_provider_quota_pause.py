"""A scan pauses, and later resumes, when the LLM provider account is out of budget."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import httpx
import pytest
from litellm.litellm_core_utils.exception_mapping_utils import exception_type
from openai import APIStatusError, PermissionDeniedError, RateLimitError

from strix.config import load_settings
from strix.config.models import provider_quota_pause
from strix.config.settings import Settings
from strix.core import execution
from strix.core.agents import AgentCoordinator, BudgetPolicy
from strix.core.execution import run_agent_loop
from strix.core.hooks import BudgetPausedError, ReportUsageHooks
from strix.core.sessions import open_agent_session
from strix.llm.provider_errors import classify_provider_failure


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable
    from pathlib import Path


def _status_error(cls: type[APIStatusError], status: int, body: dict[str, Any]) -> APIStatusError:
    request = httpx.Request("POST", "https://llm.example/v1/responses")
    response = httpx.Response(status, request=request, json={"error": body})
    return cls(body.get("message", ""), response=response, body={"error": body})


@pytest.mark.parametrize(
    "exc",
    [
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota, please check your plan.",
                "code": "insufficient_quota",
            },
        ),
        _status_error(APIStatusError, 402, {"message": "Payment Required"}),
        _status_error(
            APIStatusError,
            400,
            {"message": "Your credit balance is too low to access the API."},
        ),
        _status_error(APIStatusError, 400, {"message": "x", "code": "billing_hard_limit_reached"}),
        RuntimeError("stream ended: insufficient credits"),
        _status_error(RateLimitError, 429, {"message": "Insufficient balance, please recharge"}),
        _status_error(
            APIStatusError,
            403,
            {"message": "x", "metadata": {"error_type": "insufficient_credits"}},
        ),
        RuntimeError('mid-stream error: {"error": {"type": "billing_error", "message": "x"}}'),
        _status_error(
            RateLimitError, 429, {"message": "x", "code": "project_spend_limit_exceeded"}
        ),
        _status_error(
            RateLimitError, 429, {"message": "x", "type": "enforced_spend_limit_reached"}
        ),
        _status_error(
            RateLimitError, 429, {"message": "x", "type": "exceeded_current_quota_error"}
        ),
        _status_error(RateLimitError, 429, {"message": "plan limit", "code": "1308"}),
        # A streaming route that embeds the body as the repr of its bytes.
        RuntimeError(
            'RateLimitError: b\'{\\n  "error": {\\n    "code": 429,\\n    "message": "Resource has '
            'been exhausted.",\\n    "status": "RESOURCE_EXHAUSTED", "details": [{"violations":'
            '[{"quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}]\\n  }\\n}\\n\''
        ),
        _status_error(RateLimitError, 429, {"message": "Your project exceeded its spending cap."}),
        _status_error(
            PermissionDeniedError,
            403,
            {"message": "Billing is off.", "details": [{"reason": "BILLING_DISABLED"}]},
        ),
        # Gemini's per-day quota: same message as its per-minute throttle, told apart by quotaId.
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota.",
                "status": "RESOURCE_EXHAUSTED",
                "details": [
                    {"violations": [{"quotaId": "GenerateRequestsPerDayPerProjectPerModel"}]}
                ],
            },
        ),
    ],
)
def test_out_of_budget_errors_are_classified(exc: BaseException) -> None:
    assert classify_provider_failure(exc) == "provider_quota"


@pytest.mark.parametrize(
    "exc",
    [
        _status_error(RateLimitError, 429, {"message": "Rate limit reached for requests"}),
        # Gemini's per-minute throttle talks about quota but is a rate limit.
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota, please check your plan and billing"
                " details. Please retry in 31s.",
                "status": "RESOURCE_EXHAUSTED",
            },
        ),
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota.",
                "status": "RESOURCE_EXHAUSTED",
                "details": [
                    {"violations": [{"quotaId": "GenerateRequestsPerMinutePerProjectPerModel"}]}
                ],
            },
        ),
        # Z.ai's fair-use restriction and wrong-product key.
        _status_error(RateLimitError, 429, {"message": "restricted", "code": "1313"}),
        _status_error(RateLimitError, 429, {"message": "wrong key type", "code": "1315"}),
        # Z.ai's throttle code.
        _status_error(RateLimitError, 429, {"message": "slow down", "code": "1302"}),
        # Cerebras's per-minute token throttle.
        _status_error(
            RateLimitError, 429, {"message": "Tokens per minute", "code": "token_quota_exceeded"}
        ),
        _status_error(RateLimitError, 429, {"message": "Rate limit exhausted, slow down"}),
        # Account wording outside a 429 is not evidence: a 400 quoting the prompt can say anything.
        _status_error(
            APIStatusError, 400, {"message": "Invalid input: 'usage limit' is not valid"}
        ),
        _status_error(APIStatusError, 500, {"message": "quota exceeded while proxying"}),
        _status_error(APIStatusError, 401, {"message": "Incorrect API key provided"}),
        _status_error(APIStatusError, 500, {"message": "The server had an error"}),
        TimeoutError("timed out"),
        ValueError("context length exceeded"),
    ],
)
def test_other_errors_are_not_classified(exc: BaseException) -> None:
    assert classify_provider_failure(exc) is None


def test_wrapped_error_is_classified() -> None:
    try:
        try:
            raise _status_error(APIStatusError, 402, {"message": "Payment Required"})
        except APIStatusError as inner:
            raise RuntimeError("model call failed") from inner
    except RuntimeError as outer:
        assert classify_provider_failure(outer) == "provider_quota"


def _litellm_mapped(code: str, message: str) -> BaseException:
    """The error LiteLLM raises after mapping an OpenAI 429, as the scan sees it."""
    original = _status_error(RateLimitError, 429, {"message": message, "code": code, "type": code})
    try:
        try:
            raise original
        except RateLimitError as caught:
            exception_type(  # type: ignore[no-untyped-call]
                model="gpt-4o", original_exception=caught, custom_llm_provider="openai"
            )
    except Exception as mapped:  # noqa: BLE001
        return mapped
    raise AssertionError("LiteLLM did not map the error")


def test_litellm_mapped_openai_errors_keep_their_meaning() -> None:
    out_of_credits = _litellm_mapped(
        "insufficient_quota",
        "You exceeded your current quota, please check your plan and billing details.",
    )
    throttled = _litellm_mapped("rate_limit_exceeded", "Rate limit reached for gpt-4o on TPM.")
    assert classify_provider_failure(out_of_credits) == "provider_quota"
    assert classify_provider_failure(throttled) is None


@pytest.fixture
def opted_in(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = load_settings()
    monkeypatch.setattr(
        "strix.config.models.load_settings",
        lambda: settings.model_copy(
            update={"llm": settings.llm.model_copy(update={"pause_on_provider_quota": True})}
        ),
    )


def test_pausing_is_off_unless_opted_in(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = _status_error(RateLimitError, 429, {"code": "insufficient_quota"})
    assert classify_provider_failure(exc) == "provider_quota"
    monkeypatch.delenv("STRIX_PAUSE_ON_PROVIDER_QUOTA", raising=False)
    assert Settings().llm.pause_on_provider_quota is False
    assert provider_quota_pause(exc) is None


@pytest.mark.usefixtures("opted_in")
def test_opting_in_pauses_on_an_exhausted_account() -> None:
    exc = _status_error(RateLimitError, 429, {"code": "insufficient_quota"})
    assert provider_quota_pause(exc) == "provider_quota"


async def _coordinator(*agents: str) -> AgentCoordinator:
    coordinator = AgentCoordinator()
    for index, agent_id in enumerate(agents):
        await coordinator.register(agent_id, agent_id, None if index == 0 else agents[0])
    return coordinator


async def test_provider_pause_holds_until_resumed() -> None:
    coordinator = await _coordinator("root", "child")
    epoch = await coordinator.pause_for_provider("child", "provider_quota", "out of credits")

    assert coordinator.pause_reason == "provider_quota"
    assert coordinator.operator_paused
    assert coordinator.statuses == {"root": "running", "child": "budget_paused"}

    waiter = asyncio.create_task(coordinator.wait_for_budget_resume("child", parked_epoch=epoch))
    await asyncio.sleep(0.05)
    assert not waiter.done()

    assert await coordinator.resume_budget() == ["child"]
    await asyncio.wait_for(waiter, 1)
    assert coordinator.statuses["child"] == "running"
    assert not coordinator.budget_paused
    assert coordinator.pause_reason is None


async def test_user_message_resumes_a_provider_pause() -> None:
    coordinator = await _coordinator("root")
    await coordinator.pause_for_provider("root", "provider_quota", "out of credits")

    assert await coordinator.send("root", {"from": "user", "content": "I topped up, continue"})
    assert coordinator.pause_reason is None
    assert not coordinator.operator_paused


async def test_ending_a_provider_pause_keeps_an_operator_pause() -> None:
    coordinator = await _coordinator("root", "child")
    epoch = await coordinator.pause_for_provider("child", "provider_quota", "out of credits")
    await coordinator.pause_budget()
    await coordinator.send("root", {"from": "user", "content": "topped up"})
    assert coordinator.operator_paused

    await coordinator.pause_for_provider("child", "provider_quota", "out of credits")
    await coordinator.restore(await coordinator.snapshot())
    assert await coordinator.clear_restored_provider_pause()
    assert coordinator.operator_paused
    assert coordinator.statuses["child"] == "budget_paused"

    await coordinator.pause_for_provider("child", "provider_quota", "out of credits")
    waiter = asyncio.create_task(coordinator.wait_for_budget_resume("child", parked_epoch=epoch))
    await asyncio.sleep(0.05)
    assert not waiter.done()

    assert await coordinator.resume_budget() == ["child"]
    await asyncio.wait_for(waiter, 1)
    assert not coordinator.operator_paused


async def test_pause_reason_survives_a_snapshot() -> None:
    coordinator = await _coordinator("root")
    await coordinator.pause_for_provider("root", "provider_quota", "out of credits")
    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())
    assert restored.pause_reason == "provider_quota"
    assert restored.pause_detail == "out of credits"


class _QuotaStream:
    """One model call per run: rejected while ``state['broke']``, else the agent finishes."""

    def __init__(
        self,
        state: dict[str, Any],
        hooks: Any,
        context: dict[str, Any],
        coordinator: AgentCoordinator,
    ) -> None:
        self._state = state
        self._hooks = hooks
        self._context = context
        self._coordinator = coordinator
        self.run_loop_exception: BaseException | None = None
        self.final_output = None

    async def stream_events(self) -> AsyncIterator[Any]:
        agent_id = str(self._context["agent_id"])
        wrapper = MagicMock()
        wrapper.context = self._context
        try:
            await self._hooks.on_llm_start(wrapper, MagicMock(), None, [])
        except BudgetPausedError as exc:
            self.run_loop_exception = exc
            return
        self._state["attempts"].append(agent_id)
        if self._state["broke"]:
            raise _status_error(
                RateLimitError,
                429,
                {"message": "You exceeded your current quota.", "code": "insufficient_quota"},
            )
        await self._hooks.on_llm_end(wrapper, MagicMock(), MagicMock())
        await self._coordinator.set_status(agent_id, "completed")
        empty: tuple[Any, ...] = ()
        for item in empty:
            yield item

    def cancel(self, mode: str = "immediate") -> None:  # noqa: ARG002
        return


async def _noop_compact(*_args: Any, **_kwargs: Any) -> bool:
    return False


async def _until(predicate: Callable[[], bool], timeout: float = 5.0) -> None:
    async def poll() -> None:
        while not predicate():
            await asyncio.sleep(0.005)

    await asyncio.wait_for(poll(), timeout)


@pytest.mark.usefixtures("opted_in")
@pytest.mark.parametrize("budget_policy", ["stop", "pause"])
async def test_scan_pauses_on_quota_and_finishes_after_it_is_restored(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    budget_policy: BudgetPolicy,
) -> None:
    state: dict[str, Any] = {"broke": True, "attempts": []}
    coordinator = AgentCoordinator()
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=None, budget_policy=budget_policy)

    class _Runner:
        @staticmethod
        def run_streamed(
            agent: Any,  # noqa: ARG004
            input: Any,  # noqa: A002, ARG004
            *,
            run_config: Any,  # noqa: ARG004
            context: dict[str, Any],
            max_turns: int,  # noqa: ARG004
            session: Any,  # noqa: ARG004
            hooks: Any,
        ) -> _QuotaStream:
            return _QuotaStream(state, hooks, context, coordinator)

    monkeypatch.setattr(execution, "Runner", _Runner)
    monkeypatch.setattr(execution, "_compact_session", _noop_compact)
    monkeypatch.setattr("strix.core.hooks.get_global_report_state", lambda: None)

    tasks = []
    for agent_id, parent in (("root", None), ("child", "root")):
        await coordinator.register(agent_id, agent_id, parent)
        tasks.append(
            asyncio.create_task(
                run_agent_loop(
                    agent=MagicMock(),
                    initial_input=[],
                    run_config=MagicMock(),
                    context={"agent_id": agent_id, "parent_id": parent, "coordinator": coordinator},
                    max_turns=50,
                    coordinator=coordinator,
                    agent_id=agent_id,
                    interactive=False,
                    session=open_agent_session(agent_id, tmp_path / "agents.sqlite"),
                    hooks=hooks,
                )
            )
        )

    await _until(lambda: all(coordinator.statuses[a] == "budget_paused" for a in ("root", "child")))
    assert coordinator.pause_reason == "provider_quota"
    assert "quota" in (coordinator.pause_detail or "")
    assert not any(task.done() for task in tasks)

    attempts = len(state["attempts"])
    # The account being restored changes nothing by itself: the scan waits for a resume.
    state["broke"] = False
    await asyncio.sleep(0.05)
    assert not any(task.done() for task in tasks)
    assert len(state["attempts"]) == attempts
    await coordinator.resume_budget()

    await asyncio.wait_for(asyncio.gather(*tasks), 5)
    assert coordinator.statuses == {"root": "completed", "child": "completed"}
    assert coordinator.pause_reason is None


async def test_restarting_a_quota_paused_scan_puts_parked_agents_back_to_work() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.pause_for_provider("child", "provider_quota", "out of credits")

    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())
    assert await restored.clear_restored_provider_pause()

    assert restored.statuses == {"root": "running", "child": "running"}
    assert not restored.operator_paused
    assert not restored.budget_paused
    assert restored.pause_reason is None
    assert not await restored.clear_restored_provider_pause()


async def test_scan_fails_on_quota_as_before_when_not_opted_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state: dict[str, Any] = {"broke": True, "attempts": []}
    coordinator = AgentCoordinator()
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=None)

    class _Runner:
        @staticmethod
        def run_streamed(*_args: Any, context: dict[str, Any], hooks: Any, **_kw: Any) -> Any:
            return _QuotaStream(state, hooks, context, coordinator)

    monkeypatch.setattr(execution, "Runner", _Runner)
    monkeypatch.setattr(execution, "_compact_session", _noop_compact)
    monkeypatch.setattr(execution, "_transient_model_retry_delay", lambda _attempt: 0.0)
    monkeypatch.setattr("strix.core.hooks.get_global_report_state", lambda: None)

    await coordinator.register("root", "root", None)
    with pytest.raises(RateLimitError):
        await run_agent_loop(
            agent=MagicMock(),
            initial_input=[],
            run_config=MagicMock(),
            context={"agent_id": "root", "parent_id": None, "coordinator": coordinator},
            max_turns=50,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=open_agent_session("root", tmp_path / "agents.sqlite"),
            hooks=hooks,
        )
    assert coordinator.pause_reason is None
    assert coordinator.statuses["root"] == "failed"
    assert len(state["attempts"]) > 1


@pytest.mark.usefixtures("opted_in")
async def test_restarted_agent_reads_messages_queued_while_it_was_parked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parked = AgentCoordinator()
    await parked.register("root", "root", None)
    await parked.register("child", "child", "root")
    await parked.pause_for_provider("child", "provider_quota", "out of credits")
    await parked.send("child", {"from": "root", "content": "also check /admin"})

    coordinator = AgentCoordinator()
    await coordinator.restore(await parked.snapshot())
    await coordinator.clear_restored_provider_pause()

    state: dict[str, Any] = {"broke": False, "attempts": []}
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=None, budget_policy="stop")

    class _Runner:
        @staticmethod
        def run_streamed(*_args: Any, context: dict[str, Any], **_kwargs: Any) -> _QuotaStream:
            return _QuotaStream(state, hooks, context, coordinator)

    monkeypatch.setattr(execution, "Runner", _Runner)
    monkeypatch.setattr(execution, "_compact_session", _noop_compact)
    monkeypatch.setattr("strix.core.hooks.get_global_report_state", lambda: None)

    session = open_agent_session("child", tmp_path / "agents.sqlite")
    await asyncio.wait_for(
        run_agent_loop(
            agent=MagicMock(),
            initial_input=[],
            run_config=MagicMock(),
            context={"agent_id": "child", "parent_id": "root", "coordinator": coordinator},
            max_turns=50,
            coordinator=coordinator,
            agent_id="child",
            interactive=False,
            session=session,
            hooks=hooks,
        ),
        5,
    )

    assert "also check /admin" in str(await session.get_items())
    assert coordinator.statuses["child"] == "completed"
