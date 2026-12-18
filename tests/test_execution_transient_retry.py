from __future__ import annotations

from typing import Any, cast

import httpx
import pytest
from agents import RunConfig, Runner
from openai import (
    APIConnectionError,
    APIError,
    APIStatusError,
    APITimeoutError,
    BadRequestError,
    InternalServerError,
    RateLimitError,
)

from strix.config import codex
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.llm import compaction


def _request() -> httpx.Request:
    return httpx.Request("POST", "https://api.openai.com/v1/responses")


def _midstream_api_error() -> APIError:
    return APIError("An error occurred while processing the request.", _request(), body=None)


def _status_error(status: int) -> APIStatusError:
    return APIStatusError(
        f"status {status}",
        response=httpx.Response(status_code=status, request=_request()),
        body=None,
    )


def test_midstream_api_error_is_transient() -> None:
    assert execution._is_transient_model_error(_midstream_api_error()) is True


def test_network_errors_are_transient() -> None:
    assert execution._is_transient_model_error(APITimeoutError(_request())) is True
    assert execution._is_transient_model_error(APIConnectionError(request=_request())) is True


def test_server_errors_are_transient() -> None:
    assert (
        execution._is_transient_model_error(
            InternalServerError("boom", response=httpx.Response(500, request=_request()), body=None)
        )
        is True
    )
    for status in (502, 503, 504, 408):
        assert execution._is_transient_model_error(_status_error(status)) is True


def test_rate_limit_is_retried() -> None:
    rate_limited = RateLimitError(
        "slow down", response=httpx.Response(429, request=_request()), body=None
    )
    assert execution._is_transient_model_error(rate_limited) is True


def test_dns_and_connection_errors_are_transient() -> None:
    assert execution._is_transient_model_error(OSError("nodename nor servname provided")) is True
    assert execution._is_transient_model_error(ConnectionError("reset")) is True
    assert execution._is_transient_model_error(TimeoutError("timed out")) is True


def test_content_guardrail_is_not_retried() -> None:
    guardrail = APIError(
        "This content was flagged for possible cybersecurity risk",
        _request(),
        body=None,
    )
    assert codex.is_content_guardrail_error(guardrail) is True
    assert execution._is_transient_model_error(guardrail) is False


def test_context_overflow_is_not_replayed_as_transient() -> None:
    overflow = BadRequestError(
        "context_length_exceeded: maximum context length exceeded",
        response=httpx.Response(400, request=_request()),
        body=None,
    )
    assert execution._is_transient_model_error(overflow) is False


def test_client_errors_are_transient() -> None:
    bad_request = BadRequestError(
        "bad", response=httpx.Response(400, request=_request()), body=None
    )
    assert execution._is_transient_model_error(bad_request) is True
    for status in (401, 402, 403, 404):
        assert execution._is_transient_model_error(_status_error(status)) is False
    assert execution._is_transient_model_error(ValueError("nope")) is False


class _FakeStream:
    def __init__(
        self,
        exc: BaseException | None = None,
        replay: list[dict[str, Any]] | None = None,
    ) -> None:
        self._exc = exc
        self._events: list[Any] = []
        self._replay = replay or []
        self.run_loop_exception: BaseException | None = None

    async def stream_events(self) -> Any:
        if self._exc is not None:
            raise self._exc
        for event in self._events:
            yield event

    def to_input_list(self) -> list[dict[str, Any]]:
        return list(self._replay)


class _FakeSession:
    session_id = "fake"
    session_settings = None

    def __init__(self, items: list[dict[str, Any]]) -> None:
        self._items = list(items)

    async def get_items(self, limit: int | None = None) -> list[dict[str, Any]]:
        return list(self._items) if limit is None else list(self._items[-limit:])

    async def add_items(self, items: list[dict[str, Any]]) -> None:
        self._items.extend(items)

    async def clear_session(self) -> None:
        self._items = []

    async def pop_item(self) -> dict[str, Any] | None:
        return self._items.pop() if self._items else None


def _overflow_error() -> BadRequestError:
    return BadRequestError(
        "context_length_exceeded: maximum context length exceeded",
        response=httpx.Response(400, request=_request()),
        body=None,
    )


def _patch_fast_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_BASE_DELAY_S", 0.0)
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_MAX_DELAY_S", 0.0)


async def _run_once(
    monkeypatch: pytest.MonkeyPatch,
    streams: list[_FakeStream],
    session: Any = None,
) -> Any:
    _patch_fast_backoff(monkeypatch)
    calls = {"n": 0}

    def _fake_run_streamed(*_args: Any, **_kwargs: Any) -> _FakeStream:
        stream = streams[calls["n"]]
        calls["n"] += 1
        return stream

    monkeypatch.setattr(Runner, "run_streamed", _fake_run_streamed)

    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    result = await execution._run_cycle(
        object(),
        coordinator,
        "root",
        input_data="task",
        run_config=cast("RunConfig", object()),
        context={},
        max_turns=5,
        session=session,
        interactive=False,
        event_sink=None,
        hooks=None,
    )
    return result, calls["n"], coordinator


@pytest.mark.asyncio
async def test_run_cycle_retries_transient_midstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streams = [_FakeStream(exc=_midstream_api_error()), _FakeStream()]
    result, attempts, _coordinator = await _run_once(monkeypatch, streams)

    assert result is streams[1]
    assert attempts == 2


@pytest.mark.asyncio
async def test_run_cycle_gives_up_after_max_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streams = [
        _FakeStream(exc=_midstream_api_error())
        for _ in range(execution._MAX_TRANSIENT_MODEL_RETRIES + 1)
    ]
    with pytest.raises(APIError):
        await _run_once(monkeypatch, streams)


@pytest.mark.asyncio
async def test_run_cycle_does_not_retry_permanent_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streams = [_FakeStream(exc=ValueError("nope")), _FakeStream()]
    with pytest.raises(ValueError, match="nope"):
        await _run_once(monkeypatch, streams)


@pytest.mark.parametrize(
    ("status", "message", "expected"),
    [
        (
            404,
            "litellm.NotFoundError: NotFoundError: OpenrouterException - "
            '{"error":{"message":"No endpoints found that support image input","code":404,'
            '"metadata":{"failed_routing_step":"Filter by Image Support"}}}',
            True,
        ),
        (400, "Invalid content type. image_url is only supported by certain models.", True),
        (400, "my-model is not a multimodal model", True),
        (400, "This model doesn't support the image field for user messages.", True),
        (422, "messages[3]: unknown variant `image_url`, expected `text`", True),
        (400, "'Image URLs in user messages' functionality not supported.", True),
        (
            400,
            "OpenRouterException: Message: This model's maximum context length is 1048576 "
            "tokens, but the request requires 1073484 tokens (942412 input including "
            "image/vision expansion + 131072 for the completion). Reduce the input length "
            "or max_tokens.",
            False,
        ),
        (400, "At most 5 image(s) may be provided in one prompt.", False),
        (
            400,
            "Upstream error from Relace: Generation stopped with an incomplete tool call",
            False,
        ),
        (500, "No endpoints found that support image input", False),
    ],
)
def test_is_image_rejection(status: int, message: str, expected: bool) -> None:
    exc = APIStatusError(message, response=httpx.Response(status, request=_request()), body=None)
    assert execution._is_image_rejection(exc) is expected


async def _run_with_image_session(
    monkeypatch: pytest.MonkeyPatch, streams: list[_FakeStream]
) -> tuple[Any, int, int]:
    strips = {"n": 0}

    async def _fake_strip(_session: Any) -> bool:
        strips["n"] += 1
        return True

    async def _no_compact(*_args: Any, **_kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(execution, "strip_all_images_from_session", _fake_strip)
    monkeypatch.setattr(execution, "_compact_session", _no_compact)
    result, attempts, _coordinator = await _run_once(monkeypatch, streams, session=object())
    return result, attempts, strips["n"]


@pytest.mark.asyncio
async def test_run_cycle_strips_images_on_image_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rejection = APIStatusError(
        "No endpoints found that support image input",
        response=httpx.Response(status_code=404, request=_request()),
        body=None,
    )
    streams = [_FakeStream(exc=rejection), _FakeStream()]
    result, attempts, strips = await _run_with_image_session(monkeypatch, streams)

    assert result is streams[1]
    assert attempts == 2
    assert strips == 1


@pytest.mark.asyncio
async def test_overflow_compaction_salvages_stream_turns_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Turns the SDK has not committed yet must be in the session before
    # forced compaction rewrites it, or recovery throws that work away.
    session = _FakeSession([{"role": "user", "content": "task"}])
    seen_at_compaction: list[dict[str, Any]] = []

    async def _compact(_agent: Any, sess: Any, _config: Any, *, force: bool) -> bool:
        if not force:
            return False
        seen_at_compaction.extend(await sess.get_items())
        return True

    monkeypatch.setattr(execution, "_compact_session", _compact)
    streams = [
        _FakeStream(
            exc=_overflow_error(),
            replay=[{"role": "assistant", "content": "recon finding"}],
        ),
        _FakeStream(),
    ]
    result, attempts, _coordinator = await _run_once(monkeypatch, streams, session=session)

    assert result is streams[1]
    assert attempts == 2
    assert {"role": "assistant", "content": "recon finding"} in seen_at_compaction
    assert {"role": "assistant", "content": "recon finding"} in await session.get_items()


@pytest.mark.asyncio
async def test_overflow_retries_compaction_after_transient_summary_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A brief summary-call error must not fail the agent: retry compaction
    # (never the unchanged oversized turn) and then continue.
    session = _FakeSession([{"role": "user", "content": "task"}])
    force_calls = {"n": 0}

    async def _compact(_agent: Any, _sess: Any, _config: Any, *, force: bool) -> bool:
        if not force:
            return False
        force_calls["n"] += 1
        if force_calls["n"] == 1:
            raise compaction.CompactionSummaryError("summary call failed") from (
                InternalServerError(
                    "boom", response=httpx.Response(500, request=_request()), body=None
                )
            )
        return True

    monkeypatch.setattr(execution, "_compact_session", _compact)
    streams = [_FakeStream(exc=_overflow_error()), _FakeStream()]
    result, attempts, _coordinator = await _run_once(monkeypatch, streams, session=session)

    assert result is streams[1]
    # The oversized turn ran once before compaction; it is only re-run
    # after compaction succeeded.
    assert attempts == 2
    assert force_calls["n"] == 2


@pytest.mark.asyncio
async def test_overflow_summary_retries_are_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = _FakeSession([{"role": "user", "content": "task"}])
    force_calls = {"n": 0}

    async def _compact(_agent: Any, _sess: Any, _config: Any, *, force: bool) -> bool:
        if not force:
            return False
        force_calls["n"] += 1
        raise compaction.CompactionSummaryError("summary call failed") from (
            APIConnectionError(request=_request())
        )

    monkeypatch.setattr(execution, "_compact_session", _compact)
    streams = [_FakeStream(exc=_overflow_error())]
    with pytest.raises(BadRequestError):
        await _run_once(monkeypatch, streams, session=session)

    assert force_calls["n"] == execution._MAX_COMPACTION_SUMMARY_RETRIES + 1


@pytest.mark.asyncio
async def test_overflow_does_not_retry_permanent_summary_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = _FakeSession([{"role": "user", "content": "task"}])
    force_calls = {"n": 0}

    async def _compact(_agent: Any, _sess: Any, _config: Any, *, force: bool) -> bool:
        if not force:
            return False
        force_calls["n"] += 1
        raise compaction.CompactionSummaryError("summary call failed") from ValueError("bad key")

    monkeypatch.setattr(execution, "_compact_session", _compact)
    streams = [
        _FakeStream(
            exc=_overflow_error(),
            replay=[{"role": "assistant", "content": "recon finding"}],
        )
    ]
    with pytest.raises(BadRequestError):
        await _run_once(monkeypatch, streams, session=session)

    assert force_calls["n"] == 1
    # Even when recovery fails, the salvaged turns stay in the session.
    assert {"role": "assistant", "content": "recon finding"} in await session.get_items()
