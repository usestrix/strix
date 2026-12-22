"""Tests for LLM model configuration helpers."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import httpx
import litellm
import pytest
from agents.extensions.models.litellm_model import LitellmModel
from agents.model_settings import ModelSettings
from agents.models import _openai_shared
from agents.models.chatcmpl_converter import Converter
from agents.models.interface import ModelTracing
from agents.models.openai_chatcompletions import OpenAIChatCompletionsModel
from agents.models.openai_responses import OpenAIResponsesModel
from litellm.integrations.custom_logger import CustomLogger
from litellm.types.utils import CallTypes, LlmProviders
from litellm.utils import ProviderConfigManager
from packaging.requirements import Requirement
from packaging.version import Version

from strix.config import models
from strix.config.models import (
    StrixProvider,
    _NonStreamingModel,
    _TurnGuardModel,
    configure_sdk_model_defaults,
    model_supports_images,
    request_timeout_extra_args,
    resolve_api_type,
    routes_through_litellm,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from strix.config.settings import Settings
from strix.core.inputs import make_model_settings
from strix.llm.request_log import RequestLoggingModel


def test_request_timeout_extra_args_positive() -> None:
    assert request_timeout_extra_args(300) == {"timeout": 300}
    assert request_timeout_extra_args(10) == {"timeout": 10}


def test_request_timeout_extra_args_survives_model_settings_json_dump() -> None:
    """The Chat Completions and LiteLLM paths pydantic-serialize ModelSettings for
    their tracing span; a non-JSON-serializable timeout fails every turn there."""
    settings = ModelSettings(extra_args=request_timeout_extra_args(300))
    assert settings.to_json_dict()["extra_args"] == {"timeout": 300}


@pytest.mark.parametrize("value", [None, 0, -1])
def test_request_timeout_extra_args_disabled(value: float | None) -> None:
    assert request_timeout_extra_args(value) is None


@pytest.mark.parametrize(
    "model_name",
    [
        "anthropic/claude-sonnet-4-6",
        "bedrock/anthropic.claude-opus-4-8-v1:0",
        "vertex_ai/claude-sonnet-5",
        "Sonnet-5",
    ],
)
def test_claude_routes_reject_strict_tool_schemas(model_name: str) -> None:
    assert not supports_strict_tool_schemas(model_name)


@pytest.mark.parametrize(
    "model_name",
    ["openai/gpt-5.4", "gpt-5.4", "gemini/gemini-3.1-pro-preview"],
)
def test_other_routes_keep_strict_tool_schemas(model_name: str) -> None:
    assert supports_strict_tool_schemas(model_name)


@pytest.mark.parametrize(
    ("model_name", "api_base"),
    [
        ("DeepSeek-V4-Flash", "https://example-resource.openai.azure.com/openai/v1"),
        ("scan-primary", "https://example-resource.openai.azure.com/openai/v1"),
        ("deepseek-v4-flash", "https://example.services.ai.azure.com/models"),
        ("azure/DeepSeek-V4-Flash", None),
        ("azure/scan-primary", None),
        ("litellm/azure/DeepSeek-V4-Flash", None),
        ("any-llm/azure_ai/deepseek-v4", None),
    ],
)
def test_azure_routes_reject_strict_tool_schemas(model_name: str, api_base: str | None) -> None:
    assert not supports_strict_tool_schemas(model_name, api_base)


@pytest.mark.parametrize(
    ("model_name", "api_base"),
    [
        ("DeepSeek-V4-Flash", None),
        ("deepseek/deepseek-v4", "https://openrouter.ai/api/v1"),
        ("openrouter/deepseek/deepseek-v4-flash", "https://openrouter.ai/api/v1"),
        ("vercel_ai_gateway/deepseek/deepseek-v4-flash", "https://ai-gateway.vercel.sh/v1"),
        ("litellm/deepseek/deepseek-v4", None),
        ("any-llm/deepseek/deepseek-chat", None),
    ],
)
def test_deepseek_routes_reject_strict_tool_schemas(model_name: str, api_base: str | None) -> None:
    assert not supports_strict_tool_schemas(model_name, api_base)


@pytest.mark.parametrize(
    ("model_name", "api_base"),
    [
        ("openrouter/openai/gpt-5.4", "https://openrouter.ai/api/v1"),
        ("vercel_ai_gateway/openai/gpt-5.4", "https://ai-gateway.vercel.sh/v1"),
        ("gpt-5.4", "https://api.openai.com/v1"),
    ],
)
def test_non_azure_routes_keep_strict_tool_schemas(model_name: str, api_base: str | None) -> None:
    assert supports_strict_tool_schemas(model_name, api_base)


@pytest.mark.parametrize(
    ("model_name", "litellm"),
    [
        ("claude-sonnet-4-5", False),
        ("openai/claude-sonnet-4-5", False),
        ("any-llm/anthropic/claude-sonnet-4-5", False),
        ("anthropic/claude-sonnet-4-5", True),
        ("litellm/anthropic/claude-sonnet-4-5", True),
        ("bedrock/anthropic.claude-sonnet-4-5-20250929-v1:0", True),
        ("ollama/llama3", True),
    ],
)
def test_routes_through_litellm_matches_the_provider(
    monkeypatch: pytest.MonkeyPatch, model_name: str, litellm: bool
) -> None:
    """The helper must agree with what StrixProvider actually builds.

    Callers use it to decide whether a LiteLLM-only request field is safe to
    attach; on the SDK's own clients such a field raises TypeError mid-turn, so
    drift here breaks every request on that route.
    """
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    assert routes_through_litellm(model_name) is litellm
    try:
        model = StrixProvider().get_model(model_name)
    except ImportError:
        # any-llm's client is an optional dependency; reaching it at all already
        # proves the route is not LiteLLM's.
        assert not litellm
        return
    while isinstance(model, _NonStreamingModel | _TurnGuardModel | RequestLoggingModel):
        model = model._inner
    assert isinstance(model, LitellmModel) is litellm


@pytest.mark.parametrize(
    ("model_name", "origin", "replayed"),
    [
        ("openrouter/z-ai/glm-5.4", "openrouter/z-ai/glm-5.4", True),
        ("openrouter/moonshotai/kimi-k2", "openrouter/moonshotai/kimi-k2", True),
        ("openrouter/z-ai/glm-5.4", "openrouter/moonshotai/kimi-k2", False),
        ("ollama/llama3", "ollama/llama3", False),
    ],
)
def test_models_on_openrouter_get_their_earlier_reasoning_back(
    monkeypatch: pytest.MonkeyPatch, model_name: str, origin: str, replayed: bool
) -> None:
    """The SDK sends past reasoning back to DeepSeek only; on OpenRouter any model takes it."""
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    model = StrixProvider().get_model(model_name)
    while isinstance(model, _NonStreamingModel | _TurnGuardModel | RequestLoggingModel):
        model = model._inner
    assert isinstance(model, LitellmModel)
    items: list[Any] = [
        {"role": "user", "content": "hi"},
        {
            "type": "reasoning",
            "id": "rs_1",
            "summary": [{"type": "summary_text", "text": "thinking"}],
            "provider_data": {"model": origin},
        },
        {"type": "function_call", "call_id": "c1", "name": "f", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c1", "output": "ok"},
    ]
    messages = Converter.items_to_messages(
        items,
        model=model_name,
        should_replay_reasoning_content=model.should_replay_reasoning_content,
    )
    assistant = next(message for message in messages if message["role"] == "assistant")
    assert assistant.get("reasoning_content") == ("thinking" if replayed else None)


def test_api_type_override_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM", "gpt-4")
    monkeypatch.setenv("STRIX_API_TYPE", "chat_completions")
    assert uses_chat_completions_tool_schema("gpt-4", Settings()) is True
    monkeypatch.setenv("STRIX_LLM", "openai/gpt-4")
    monkeypatch.setenv("STRIX_API_TYPE", "responses")
    assert uses_chat_completions_tool_schema("openai/gpt-4", Settings()) is False
    monkeypatch.setenv("STRIX_LLM", "anthropic/claude-sonnet-4-5")
    assert uses_chat_completions_tool_schema("anthropic/claude-sonnet-4-5", Settings()) is True


@pytest.mark.parametrize(
    ("api_type", "expected"),
    [
        (None, OpenAIResponsesModel),
        ("chat_completions", OpenAIChatCompletionsModel),
        ("responses", OpenAIResponsesModel),
    ],
)
def test_api_type_overrides_the_api_base_route(
    monkeypatch: pytest.MonkeyPatch, api_type: str | None, expected: type
) -> None:
    """gpt-5 is catalogued on /v1/responses, so a base URL alone changes nothing."""
    monkeypatch.setattr(_openai_shared, "_use_responses_by_default", True)
    monkeypatch.setattr(_openai_shared, "_default_openai_client", None)
    monkeypatch.setattr(_openai_shared, "_default_openai_key", None)
    monkeypatch.setattr(litellm, "api_key", None)
    monkeypatch.setattr(litellm, "api_base", None)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("OPENAI_BASE_URL", "")
    monkeypatch.setenv("STRIX_LLM", "gpt-5")
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_API_BASE", "https://gateway.example/v1")
    monkeypatch.delenv("STRIX_API_TYPE", raising=False)
    if api_type is not None:
        monkeypatch.setenv("STRIX_API_TYPE", api_type)
    configure_sdk_model_defaults(Settings())
    model = StrixProvider().get_model("gpt-5")
    while isinstance(model, _NonStreamingModel | _TurnGuardModel | RequestLoggingModel):
        model = model._inner
    assert isinstance(model, expected)


def _settings(monkeypatch: pytest.MonkeyPatch, model: str, api_base: str | None) -> Settings:
    monkeypatch.setenv("STRIX_LLM", model)
    monkeypatch.delenv("STRIX_API_TYPE", raising=False)
    for name in ("LLM_API_BASE", "OPENAI_API_BASE", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    if api_base is not None:
        monkeypatch.setenv("LLM_API_BASE", api_base)
    return Settings()


@pytest.mark.parametrize(
    "api_base", [None, "https://api.openai.com/v1", "https://gateway.example/v1"]
)
def test_resolve_api_type_follows_the_catalog_not_the_base_url(
    monkeypatch: pytest.MonkeyPatch, api_base: str | None
) -> None:
    """Responses when LiteLLM lists /v1/responses for the model, chat completions otherwise."""
    settings = _settings(monkeypatch, "gpt-5", api_base)
    for model in ("gpt-5", "gpt-5.6-sol", "openai/gpt-5.4", "gpt-daybreak-blue-latest"):
        assert resolve_api_type(model, settings) == "responses", model
        assert uses_chat_completions_tool_schema(model, settings) is False, model
    for model in ("gpt-4o", "my-private-model"):
        assert resolve_api_type(model, settings) == "chat_completions", model
        assert uses_chat_completions_tool_schema(model, settings) is True, model


def test_resolve_api_type_explicit_override_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    _settings(monkeypatch, "gpt-daybreak-blue-latest", "https://gateway.example/v1")
    monkeypatch.setenv("STRIX_API_TYPE", "chat_completions")
    assert resolve_api_type("gpt-daybreak-blue-latest", Settings()) == "chat_completions"
    monkeypatch.setenv("STRIX_API_TYPE", "Responses")
    assert resolve_api_type("gpt-5", Settings()) == "responses"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("None", "none"), ("HIGH", "high"), (" xhigh ", "xhigh"), ("Max", "max")],
)
def test_reasoning_effort_is_case_insensitive(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: str
) -> None:
    monkeypatch.setenv("STRIX_REASONING_EFFORT", raw)
    monkeypatch.setenv("STRIX_DEDUPE_REASONING_EFFORT", raw)
    settings = Settings()
    assert settings.llm.reasoning_effort == expected
    assert settings.dedupe.reasoning_effort == expected


def test_configure_sdk_api_route_follows_the_given_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``model=`` override picks its own route, not ``STRIX_LLM``'s."""
    routes: list[str] = []
    monkeypatch.setattr(models, "set_default_openai_api", routes.append)
    settings = _settings(monkeypatch, "gpt-5", "https://gateway.example/v1")

    models.configure_sdk_api_route("gpt-5", settings)
    models.configure_sdk_api_route("my-private-model", settings)

    assert routes == ["responses", "chat_completions"]


def test_image_support_follows_the_catalog(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(litellm.model_cost, "acme-text", {})
    monkeypatch.setitem(litellm.model_cost, "acme-vision", {"supports_vision": True})
    assert model_supports_images("acme-text") is False
    assert model_supports_images("litellm/openai/acme-vision") is True
    assert model_supports_images("acme-unknown-model") is True


def test_ollama_stream_keeps_parallel_tool_calls_separate() -> None:
    """LiteLLM < 1.111.0 gave every streamed Ollama tool call ``index=0``, so
    parallel calls merged into one call with concatenated, invalid JSON."""
    config = ProviderConfigManager.get_provider_chat_config(
        model="llama3", provider=LlmProviders.OLLAMA_CHAT
    )
    assert config is not None
    handler = config.get_model_response_iterator(streaming_response=iter([]), sync_stream=True)
    assert hasattr(handler, "chunk_parser")

    calls: dict[int, dict[str, str]] = {}
    for name, args in [("list_files", {"path": "/"}), ("exec_command", {"cmd": "id"})]:
        chunk = {
            "model": "llama3",
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"function": {"name": name, "arguments": args}}],
            },
            "done": False,
        }
        for tc in handler.chunk_parser(chunk).choices[0].delta.tool_calls or []:
            call = calls.setdefault(tc.index, {"name": "", "arguments": ""})
            call["name"] = tc.function.name or call["name"]
            call["arguments"] += tc.function.arguments or ""

    assert sorted(calls) == [0, 1]
    assert calls[0]["name"] == "list_files"
    assert json.loads(calls[0]["arguments"]) == {"path": "/"}
    assert calls[1]["name"] == "exec_command"
    assert json.loads(calls[1]["arguments"]) == {"cmd": "id"}


def test_pyproject_enforces_litellm_minimum_version() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    project = pyproject["project"]
    assert isinstance(project, dict)
    litellm_reqs = [
        Requirement(dep)
        for dep in project["dependencies"]
        if Requirement(dep).name.lower() == "litellm"
    ]
    assert len(litellm_reqs) == 1
    spec = litellm_reqs[0].specifier
    assert not spec.contains("1.101.0")
    assert not spec.contains("1.110.99")
    assert any(s.operator == ">=" and Version(s.version) >= Version("1.111.0") for s in spec)


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("custom_headers", [False, True])
@pytest.mark.parametrize(
    ("model_name", "api_base"),
    [
        ("azure_ai/example-deployment", "https://example.openai.azure.com/openai/v1"),
        ("litellm/azure_ai/example-deployment", "https://example.services.ai.azure.com"),
    ],
)
async def test_azure_ai_headers_stay_out_of_the_request_body(
    monkeypatch: pytest.MonkeyPatch,
    model_name: str,
    api_base: str,
    stream: bool,
    custom_headers: bool,
) -> None:
    """Azure answers 400 ``Unrecognized request argument supplied: extra_headers``
    when the header mapping is also sent as a field of the JSON body."""
    sent: list[httpx.Request] = []

    async def capture(
        _client: httpx.AsyncClient, request: httpx.Request, **_: Any
    ) -> httpx.Response:
        sent.append(request)
        reply = {
            "id": "chatcmpl-1",
            "object": "chat.completion.chunk" if stream else "chat.completion",
            "created": 0,
            "model": "example-deployment",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "stop",
                    ("delta" if stream else "message"): {"role": "assistant", "content": "ok"},
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        if stream:
            return httpx.Response(
                200,
                request=request,
                headers={"content-type": "text/event-stream"},
                text=f"data: {json.dumps(reply)}\n\ndata: [DONE]\n\n",
            )
        return httpx.Response(200, request=request, json=reply)

    monkeypatch.setattr(httpx.AsyncClient, "send", capture)
    monkeypatch.setenv("STRIX_LLM", model_name)
    monkeypatch.setattr(litellm, "callbacks", [])

    model = StrixProvider(api_key="test-key", base_url=api_base).get_model(model_name)
    settings = ModelSettings(
        extra_headers={"X-Tenant": "acme"}, extra_args={"headers": {"X-Trace": "123"}}
    )
    args: dict[str, Any] = {
        "system_instructions": None,
        "input": "hi",
        "model_settings": settings if custom_headers else ModelSettings(),
        "tools": [],
        "output_schema": None,
        "handoffs": [],
        "tracing": ModelTracing.DISABLED,
        "previous_response_id": None,
        "conversation_id": None,
        "prompt": None,
    }
    if stream:
        async for _ in model.stream_response(**args):
            pass
    else:
        await model.get_response(**args)

    assert len(sent) == 1
    body = json.loads(sent[0].content)
    assert body.get("stream", False) is stream
    assert "extra_headers" not in body
    assert "headers" not in body
    assert sent[0].headers["api-key"] == "test-key"
    if custom_headers:
        assert sent[0].headers["x-trace"] == "123"
        assert sent[0].headers["x-tenant"] == "acme"
    assert sent[0].headers["user-agent"].startswith("Agents/Python")


async def test_azure_header_hook_is_installed_once_and_only_changes_azure_ai_chat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(litellm, "callbacks", [])
    provider = StrixProvider(api_key="test-key")
    provider.get_model("azure_ai/first")
    provider.get_model("azure_ai/second")
    (hook,) = litellm.callbacks
    assert isinstance(hook, CustomLogger)
    kwargs: dict[str, object] = {"model": "azure_ai/first", "extra_headers": {"X-Tenant": "acme"}}
    assert await hook.async_pre_call_deployment_hook(kwargs, CallTypes.aembedding) is None
    kwargs["model"] = "azure/first"
    assert await hook.async_pre_call_deployment_hook(kwargs, CallTypes.acompletion) is None


@pytest.mark.parametrize("model_name", ["ollama/llama4", "ollama_chat/llama4"])
async def test_uncatalogued_ollama_models_omit_think_by_default(
    monkeypatch: pytest.MonkeyPatch,
    model_name: str,
) -> None:
    """LiteLLM translates reasoning_effort into ``think: true`` for Ollama chat
    requests, which Ollama rejects with HTTP 400 on non-thinking models like Llama 4."""
    sent: list[httpx.Request] = []

    async def capture(
        _client: httpx.AsyncClient, request: httpx.Request, **_: Any
    ) -> httpx.Response:
        sent.append(request)
        return httpx.Response(
            200,
            request=request,
            json={
                "model": "llama4",
                "message": {"role": "assistant", "content": "ok"},
                "done": True,
                "prompt_eval_count": 1,
                "eval_count": 1,
            },
        )

    monkeypatch.setattr(httpx.AsyncClient, "send", capture)
    monkeypatch.setattr(litellm, "drop_params", True)
    monkeypatch.setenv("STRIX_LLM", model_name)

    model = StrixProvider(base_url="http://localhost:11434").get_model(model_name)
    settings = make_model_settings("high", model_name=model_name)
    await model.get_response(
        system_instructions=None,
        input="hi",
        model_settings=settings,
        tools=[],
        output_schema=None,
        handoffs=[],
        tracing=ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )

    assert len(sent) == 1
    body = json.loads(sent[0].content)
    assert "think" not in body
