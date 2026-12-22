"""The list of Bedrock models on the start page. AWS is a stand-in on this machine."""

from __future__ import annotations

import asyncio
import os
from typing import TYPE_CHECKING, Any

import pytest
from aiohttp import web
from botocore.exceptions import UnauthorizedSSOTokenError

from strix.interface.web import bedrock_models
from strix.interface.web.bedrock_models import list_bedrock_models


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

ARN = "arn:aws:bedrock:eu-central-1::foundation-model/"


def _model(name: str, **changes: Any) -> dict[str, Any]:
    return {
        "modelArn": ARN + name,
        "modelId": name,
        "modelName": name.partition(".")[2],
        "providerName": "Vendor",
        "inputModalities": ["TEXT"],
        "outputModalities": ["TEXT"],
        "inferenceTypesSupported": ["ON_DEMAND"],
        "modelLifecycle": {"status": "ACTIVE"},
        **changes,
    }


def _profile(name: str, target: str) -> dict[str, Any]:
    return {
        "inferenceProfileName": name,
        "inferenceProfileId": f"eu.{target}",
        "inferenceProfileArn": "arn:aws:bedrock:eu-central-1:1:inference-profile/x",
        "models": [{"modelArn": ARN + target}],
        "status": "ACTIVE",
        "type": "SYSTEM_DEFINED",
    }


@pytest.fixture
def aws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    for name in list(os.environ):
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    config = tmp_path / "config"
    config.write_text("[profile pentest]\nregion = eu-central-1\n")
    settings = {
        "AWS_CONFIG_FILE": str(config),
        "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"),
        "AWS_EC2_METADATA_DISABLED": "true",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    return settings


@pytest.fixture
def listing(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[dict[str, Any]]]:
    def run(models: list[dict[str, Any]], *pages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        class Client:
            def list_foundation_models(self, **_kwargs: Any) -> dict[str, Any]:
                return {"modelSummaries": models}

            def get_paginator(self, _name: str) -> Any:
                return self

            def paginate(self, **_kwargs: Any) -> list[dict[str, Any]]:
                return [{"inferenceProfileSummaries": page} for page in pages]

        monkeypatch.setattr(bedrock_models, "_client", lambda: (Client(), "eu-central-1"))
        return list_bedrock_models()[1]

    return run


def test_only_models_a_scan_could_use_are_offered(
    listing: Callable[..., list[dict[str, Any]]],
) -> None:
    found = listing(
        [
            _model("v.direct"),
            _model("v.profile-only", inferenceTypesSupported=["INFERENCE_PROFILE"]),
            _model("v.old", modelLifecycle={"status": "LEGACY"}),
            _model("v.speech", inputModalities=["SPEECH"]),
            _model("v.rerank-v1"),
        ],
        [_profile("EU Old", "v.old"), _profile("EU Embed", "v.embed")],
        [_profile("EU Profile Only", "v.profile-only")],
    )
    assert [(item["id"], item["name"]) for item in found] == [
        ("bedrock/eu.v.profile-only", "EU Profile Only"),
        ("bedrock/v.direct", "Vendor direct"),
    ]
    assert not any(item["tools"] for item in found)


def test_known_tool_use_is_marked(listing: Callable[..., list[dict[str, Any]]]) -> None:
    [found] = listing([_model("anthropic.claude-3-5-sonnet-20240620-v1:0")])
    assert found["tools"] is True


@pytest.mark.usefixtures("aws")
def test_a_lost_sign_in_says_what_to_do(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse() -> Any:
        raise UnauthorizedSSOTokenError

    monkeypatch.setattr(bedrock_models, "_client", refuse)
    with pytest.raises(ValueError, match=r"sign-in is missing or has expired\. Sign in first"):
        list_bedrock_models()


@pytest.mark.usefixtures("aws")
def test_a_missing_region_or_login_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="region"):
        list_bedrock_models()
    monkeypatch.setenv("AWS_PROFILE", "pentest")
    with pytest.raises(ValueError, match="No AWS credentials"):
        list_bedrock_models()


@pytest.mark.usefixtures("aws")
async def test_the_real_client_signs_with_the_chosen_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    async def reply(request: web.Request) -> web.Response:
        seen.append(request.headers["Authorization"])
        if request.path == "/foundation-models":
            return web.json_response({"modelSummaries": [_model("v.direct")]})
        return web.json_response({"message": "not allowed"}, status=403)

    app = web.Application()
    app.router.add_get("/{path:.*}", reply)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    monkeypatch.setenv("AWS_ENDPOINT_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("AWS_REGION", "eu-central-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKID" + "EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    # Keys of other providers, which the model settings would pick up.
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    monkeypatch.setenv("LLM_API_KEY", "other-key")
    try:
        with pytest.raises(ValueError, match=r"refused to list the models.*not allowed"):
            await asyncio.to_thread(list_bedrock_models)
        assert seen
        assert all("Credential=AKIDEXAMPLE/" in header for header in seen)
        monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-key")
        # botocore only sends such a key over https, so it chose the key and stopped there.
        with pytest.raises(ValueError, match="Bearer authorization requires"):
            await asyncio.to_thread(list_bedrock_models)
    finally:
        await runner.cleanup()
