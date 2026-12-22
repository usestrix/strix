"""A configured API address gets every request, whatever provider the model names.

LiteLLM fills in the provider's own address for many prefixes, which beats its
process-wide default. The prompt and the key then left for a host nobody chose.
"""

from __future__ import annotations

import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any
from unittest import mock

import litellm
import pytest
from agents.models import _openai_shared

from strix.config import loader
from strix.config.loader import load_settings
from strix.config.models import (
    StrixProvider,
    configure_sdk_model_defaults,
    provider_for_model,
    resolve_effort_models,
)
from strix.config.settings import ActionApprovalSettings
from strix.core.action_approvals import LlmJudge
from strix.interface.scan_setup import preflight_request
from strix.report.dedupe import resolve_dedupe_model


if TYPE_CHECKING:
    from collections.abc import Iterator

    from agents.models.interface import Model


KEY = "configured-key"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
CONNECTION_NAMES = ("STRIX_", "LLM_", "DEDUPE_", "ACTION_APPROVAL_", "AWS_")

_COMPLETION = {
    "id": "c1",
    "object": "chat.completion",
    "created": 1,
    "model": "m",
    "choices": [
        {
            "index": 0,
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": '{"risky":false,"category":"safe","reason":"Read only."}',
            },
        }
    ],
    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.keys.append(self.headers.get("Authorization"))  # type: ignore[attr-defined]
        payload = json.dumps(_COMPLETION).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _Endpoint:
    def __init__(self) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.keys: list[str | None] = []
        self.server.keys = self.keys  # type: ignore[attr-defined]
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def endpoint() -> Iterator[_Endpoint]:
    served = _Endpoint()
    yield served
    served.close()


@pytest.fixture
def side_endpoint() -> Iterator[_Endpoint]:
    served = _Endpoint()
    yield served
    served.close()


@pytest.fixture(autouse=True)
def other_hosts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Refuse every connection off this machine and record who was asked for."""
    asked: list[str] = []
    getaddrinfo, connect = socket.getaddrinfo, socket.socket.connect

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else host
        if name is not None and name not in LOOPBACK:
            asked.append(name)
            raise socket.gaierror(f"blocked by the test: {name}")
        return getaddrinfo(host, *args, **kwargs)

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if isinstance(address, tuple) and address[0] not in LOOPBACK:
            asked.append(address[0])
            raise OSError(f"blocked by the test: {address[0]}")
        return connect(self, address)

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    return asked


@pytest.fixture(autouse=True)
def _clean_connection(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Iterator[None]:
    """No connection settings from this machine, and none left behind."""
    for name in ("api_key", "api_base", "headers"):
        monkeypatch.setattr(litellm, name, None)
    for name in ("_default_openai_key", "_default_openai_client"):
        monkeypatch.setattr(_openai_shared, name, None)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", tmp_path / "none.json", raising=False)
    with mock.patch.dict(os.environ):
        for name in list(os.environ):
            if name.startswith(CONNECTION_NAMES) or name.endswith(
                ("_API_KEY", "_API_BASE", "_BASE_URL")
            ):
                del os.environ[name]
        os.environ["STRIX_TELEMETRY"] = "false"
        yield


def _configure(**environment: str) -> None:
    os.environ.update(environment)
    loader._cached = None
    configure_sdk_model_defaults(load_settings())


async def _ask(model: Model, name: str) -> None:
    await preflight_request(
        model,
        model_name=name,
        extra_headers=None,
        extra_body=None,
        timeout=10,
        api_base_setting="LLM_API_BASE",
    )


# One of each way LiteLLM picks an address: its enum providers, its JSON
# registry, the ones that already took the global default, and the SDK's client.
ROUTES = [
    "deepseek/x",
    "tencent/x",
    "fireworks_ai/x",
    "mistral/x",
    "groq/x",
    "xai/x",
    "together_ai/x",
    "perplexity/x",
    "vercel_ai_gateway/zai/x",
    "hosted_vllm/x",
    "publicai/x",
    "litellm/deepseek/x",
    "openrouter/a/b",
    "openai/x",
    "x",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ROUTES)
async def test_the_main_model_only_reaches_the_configured_address(
    endpoint: _Endpoint, other_hosts: list[str], name: str
) -> None:
    _configure(STRIX_LLM=name, LLM_API_KEY=KEY, LLM_API_BASE=endpoint.url)

    await _ask(StrixProvider().get_model(name), name)

    assert endpoint.keys == [f"Bearer {KEY}"]
    assert other_hosts == []


@pytest.mark.asyncio
async def test_a_provider_key_in_the_shell_does_not_go_to_the_configured_address(
    endpoint: _Endpoint, other_hosts: list[str]
) -> None:
    os.environ["DEEPSEEK_API_KEY"] = "the-real-deepseek-key"
    os.environ["DEEPSEEK_API_BASE"] = "https://provider.example/v1"
    _configure(STRIX_LLM="deepseek/x", LLM_API_KEY=KEY, LLM_API_BASE=endpoint.url)

    await _ask(StrixProvider().get_model("deepseek/x"), "deepseek/x")

    assert endpoint.keys == [f"Bearer {KEY}"]
    assert other_hosts == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "variable"),
    [
        ("deepseek/x", "DEEPSEEK_API_KEY"),
        ("groq/x", "GROQ_API_KEY"),
        ("compactifai/x", "COMPACTIFAI_API_KEY"),
    ],
)
async def test_without_a_configured_key_the_providers_own_key_stays_here(
    endpoint: _Endpoint, name: str, variable: str
) -> None:
    os.environ[variable] = "the-real-provider-key"
    _configure(STRIX_LLM=name, LLM_API_BASE=endpoint.url)

    await _ask(StrixProvider().get_model(name), name)

    assert endpoint.keys == ["Bearer not-needed"]


@pytest.mark.asyncio
async def test_openrouter_still_reads_its_key_from_the_shell(endpoint: _Endpoint) -> None:
    os.environ["OPENROUTER_API_KEY"] = "shell-key"
    _configure(STRIX_LLM="openrouter/a/b", LLM_API_BASE=endpoint.url)

    await _ask(StrixProvider().get_model("openrouter/a/b"), "openrouter/a/b")

    assert endpoint.keys == ["Bearer shell-key"]


@pytest.mark.asyncio
async def test_effort_models_only_reach_the_configured_address(
    endpoint: _Endpoint, other_hosts: list[str]
) -> None:
    _configure(
        STRIX_LLM="openai/x",
        STRIX_EFFORT_LLMS="deepseek/x,groq/x",
        LLM_API_KEY=KEY,
        LLM_API_BASE=endpoint.url,
    )
    settings = load_settings()

    for name in resolve_effort_models("openai/x", settings):
        await _ask(provider_for_model(name, settings).get_model(name), name)

    assert endpoint.keys == [f"Bearer {KEY}"] * 2
    assert other_hosts == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("own_key", "sent"), [("", KEY), ("side-key", "side-key")])
async def test_side_models_without_an_address_use_the_main_one(
    endpoint: _Endpoint, other_hosts: list[str], own_key: str, sent: str
) -> None:
    side = {"DEDUPE_LLM_API_KEY": own_key, "ACTION_APPROVAL_API_KEY": own_key} if own_key else {}
    _configure(
        STRIX_LLM="openai/x",
        LLM_API_KEY=KEY,
        LLM_API_BASE=endpoint.url,
        STRIX_DEDUPE_MODEL="deepseek/x",
        STRIX_ACTION_APPROVAL_MODEL="deepseek/x",
        **side,
    )

    await _ask(resolve_dedupe_model(load_settings().dedupe, "deepseek/x"), "deepseek/x")
    await LlmJudge(ActionApprovalSettings()).evaluate({})

    assert set(endpoint.keys) == {f"Bearer {sent}"}
    assert other_hosts == []


@pytest.mark.asyncio
async def test_side_models_keep_their_own_address(
    endpoint: _Endpoint, side_endpoint: _Endpoint, other_hosts: list[str]
) -> None:
    _configure(
        STRIX_LLM="deepseek/x",
        LLM_API_KEY=KEY,
        LLM_API_BASE=endpoint.url,
        STRIX_DEDUPE_MODEL="deepseek/x",
        DEDUPE_LLM_API_KEY="side-key",
        DEDUPE_LLM_API_BASE=side_endpoint.url,
        ACTION_APPROVAL_API_KEY="side-key",
        ACTION_APPROVAL_API_BASE=side_endpoint.url,
    )

    await _ask(resolve_dedupe_model(load_settings().dedupe, "deepseek/x"), "deepseek/x")
    await LlmJudge(ActionApprovalSettings()).evaluate({})

    assert set(side_endpoint.keys) == {"Bearer side-key"}
    assert endpoint.keys == []
    assert other_hosts == []


def _connection(name: str) -> tuple[str | None, str | None]:
    model: Any = StrixProvider().get_model(name)
    while hasattr(model, "_inner"):
        model = model._inner
    return model.api_key, model.base_url


@pytest.mark.parametrize(
    "name",
    [
        "bedrock/anthropic.claude-sonnet-4-5-20250929-v1:0",
        "litellm/bedrock/converse/x",
        "litellm/anthropic.claude-3-5-sonnet-20240620-v1:0",
        "bedrock_mantle/x",
        "sagemaker_chat/x",
        "vertex_ai/gemini-2.5-pro",
        "gemini/gemini-2.5-pro",
        "ollama/llama3",
        "ollama_chat/llama3",
    ],
)
def test_cloud_and_ollama_routes_are_left_to_litellm(name: str) -> None:
    """A leftover address must not get requests signed for AWS or Google."""
    _configure(STRIX_LLM=name, LLM_API_KEY=KEY, LLM_API_BASE="http://127.0.0.1:9/v1")

    assert _connection(name) == (None, None)


@pytest.mark.asyncio
async def test_bedrock_still_goes_to_aws_next_to_a_leftover_address(
    endpoint: _Endpoint, other_hosts: list[str]
) -> None:
    name = "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0"
    for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        os.environ[variable] = "test"
    os.environ["AWS_REGION"] = "us-east-1"
    _configure(STRIX_LLM=name, LLM_API_BASE=endpoint.url)

    with pytest.raises(Exception, match="bedrock-runtime"):
        await _ask(StrixProvider().get_model(name), name)

    assert set(other_hosts) == {"bedrock-runtime.us-east-1.amazonaws.com"}
    assert endpoint.keys == []


def test_nothing_is_passed_without_a_configured_address() -> None:
    _configure(STRIX_LLM="deepseek/x", LLM_API_KEY=KEY)

    assert _connection("deepseek/x") == (None, None)


def test_a_side_model_ignores_the_address_next_to_a_subscription_model() -> None:
    """Nothing else uses LLM_API_BASE while the main model is a ChatGPT subscription."""
    _configure(STRIX_LLM="chatgpt/gpt-5", LLM_API_KEY=KEY, LLM_API_BASE="http://127.0.0.1:9/v1")

    assert _connection("deepseek/x") == (None, None)


REFUSED = [
    "replicate/meta/x",
    "bytez/x",
    "sap/x",
    "github_copilot/x",
    "microsoft_365_copilot/x",
    "litellm/replicate/meta/x",
    "openrouter/replicate/x",
    "anthropic/llama-on-replicate",
    "any-llm/deepseek/x",
]


@pytest.mark.parametrize("name", REFUSED)
def test_a_provider_that_ignores_the_address_is_refused(name: str, other_hosts: list[str]) -> None:
    _configure(STRIX_LLM=name, LLM_API_KEY=KEY, LLM_API_BASE="http://127.0.0.1:9/v1")
    # Applying the settings starts GitHub Copilot's sign-in, which carries no key.
    other_hosts.clear()

    with pytest.raises(ValueError, match="cannot use a custom API address"):
        StrixProvider().get_model(name)
    assert other_hosts == []


def test_a_side_models_own_address_is_refused_too() -> None:
    _configure(STRIX_LLM="openai/x", LLM_API_KEY=KEY)

    with pytest.raises(ValueError, match="cannot use a custom API address"):
        StrixProvider(base_url="http://127.0.0.1:9/v1").get_model("replicate/meta/x")


def test_an_effort_model_on_aws_is_not_behind_the_shared_address() -> None:
    _configure(
        STRIX_LLM="openai/x",
        STRIX_EFFORT_LLMS="bedrock/converse/x",
        LLM_API_KEY=KEY,
        LLM_API_BASE="http://127.0.0.1:9/v1",
    )

    with pytest.raises(ValueError, match="different provider"):
        resolve_effort_models("openai/x", load_settings())
