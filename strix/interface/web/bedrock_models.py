"""The Bedrock models an AWS account offers in a region, for the list on the start page.

AWS does not charge for these two calls. They run in the process of the model
check, so they use exactly the credentials a scan would use.
"""

from __future__ import annotations

import os
from typing import Any, cast

import litellm
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from botocore.session import Session
from litellm.llms.bedrock.base_aws_llm import BaseAWSLLM

from strix.llm.provider_errors import SIGN_IN_LOST, classify_sign_in_loss


_NO_CREDENTIALS = "No AWS credentials found. Choose an AWS profile first"
_CONFIG = Config(connect_timeout=5, read_timeout=15, retries={"total_max_attempts": 2})


def list_bedrock_models() -> tuple[str, list[dict[str, Any]]]:
    """The region asked and its models.

    Each has the ``id`` for STRIX_LLM, a ``name``, and whether it is known to use ``tools``.
    """
    try:
        client, region = _client()
        found = _usable_models(client)
    except ClientError as exc:
        error = cast("dict[str, str]", cast("Any", exc).response.get("Error", {}))
        raise ValueError(
            "AWS refused to list the models. You can still type a model ID. "
            f"{error.get('Message') or error.get('Code')}"
        ) from None
    except NoCredentialsError:
        raise ValueError(_NO_CREDENTIALS) from None
    except BotoCoreError as exc:
        if lost := classify_sign_in_loss(exc):
            raise ValueError(f"{SIGN_IN_LOST[lost]}. Sign in first") from None
        raise ValueError(f"The models could not be listed: {exc}") from None
    return region, [
        {
            "id": f"bedrock/{model}",
            "name": name,
            "tools": litellm.supports_function_calling(f"bedrock/{model}"),
        }
        for model, name in sorted(found.items(), key=lambda item: item[1].casefold())
    ]


def _client() -> tuple[Any, str]:
    session = cast("Any", Session())
    # The order of LiteLLM, which does not look at AWS_PROFILE_NAME for the region.
    region = (
        os.environ.get("AWS_REGION_NAME")
        or os.environ.get("AWS_REGION")
        or session.get_config_variable("region")
    )
    if not region:
        raise ValueError("Enter the AWS region first")
    keys: dict[str, str] = {}
    if not os.environ.get("AWS_BEARER_TOKEN_BEDROCK"):
        # LiteLLM decides which profile or role the scan uses, so it decides here too.
        # Like LiteLLM, never fall back to LLM_API_KEY: it may belong to another provider.
        credentials: Any = cast("Any", BaseAWSLLM()).get_credentials()
        if credentials is None:
            raise ValueError(_NO_CREDENTIALS)
        frozen = credentials.get_frozen_credentials()
        keys = {
            "aws_access_key_id": frozen.access_key,
            "aws_secret_access_key": frozen.secret_key,
            "aws_session_token": frozen.token,
        }
    return session.create_client("bedrock", region_name=region, config=_CONFIG, **keys), region


def _usable_models(client: Any) -> dict[str, str]:
    """Names by ID: models a request may name directly, and AWS's cross-region profiles."""
    names: dict[str, str] = {}
    found: dict[str, str] = {}
    for model in client.list_foundation_models(byOutputModality="TEXT")["modelSummaries"]:
        model_id = model["modelId"]
        if (
            "TEXT" not in model.get("inputModalities", [])
            or model.get("modelLifecycle", {}).get("status") != "ACTIVE"
            or "rerank" in model_id
        ):
            continue
        names[model_id] = f"{model.get('providerName', '')} {model.get('modelName', '')}".strip()
        if "ON_DEMAND" in model.get("inferenceTypesSupported", []):
            found[model_id] = names[model_id]
    pages = client.get_paginator("list_inference_profiles").paginate(typeEquals="SYSTEM_DEFINED")
    for page in pages:
        for profile in page["inferenceProfileSummaries"]:
            targets = {model["modelArn"].rpartition("/")[2] for model in profile["models"]}
            if profile["status"] == "ACTIVE" and targets & names.keys():
                found[profile["inferenceProfileId"]] = profile["inferenceProfileName"]
    return found
