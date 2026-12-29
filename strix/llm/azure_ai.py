"""Keep HTTP headers out of Azure AI chat request bodies."""

from typing import Any

import litellm
from litellm.integrations.custom_logger import CustomLogger
from litellm.types.utils import CallTypes


class _AzureAIHeaders(CustomLogger):
    async def async_pre_call_deployment_hook(
        self, kwargs: dict[str, Any], call_type: CallTypes | None
    ) -> dict[str, Any] | None:
        model = kwargs.get("model")
        if not isinstance(model, str) or not model.startswith("azure_ai/"):
            return None
        if call_type != CallTypes.acompletion or kwargs.get("extra_headers") is None:
            return None
        # LiteLLM serializes extra_headers as a chat parameter but sends
        # headers only to the HTTP client.
        request = kwargs.copy()
        request["headers"] = {**request.pop("extra_headers"), **(request.get("headers") or {})}
        return request


def install_header_hook() -> None:
    litellm.logging_callback_manager.add_litellm_callback(_AzureAIHeaders())
