"""Strix application settings — pydantic-settings powered."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
ApiType = Literal["responses", "chat_completions"]

DEFAULT_MAX_TURNS = 500


def _lowercase(value: object) -> object:
    """Enum-like env values are matched case-insensitively (``None`` is ``none``)."""
    return value.strip().lower() if isinstance(value, str) else value


_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="STRIX_LLM")
    subagent_model: str | None = Field(default=None, alias="STRIX_SUBAGENT_LLM")
    api_type: ApiType | None = Field(
        default=None,
        validation_alias=AliasChoices("STRIX_API_TYPE", "STRIX_FORCE_API"),
        description="Force 'responses' or 'chat_completions' API path",
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"),
        repr=False,
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="LLM_EXTRA_BODY",
        repr=False,
    )
    reasoning_effort: ReasoningEffort = Field(default="high", alias="STRIX_REASONING_EFFORT")
    subagent_reasoning_effort: ReasoningEffort | None = Field(
        default=None, alias="STRIX_SUBAGENT_REASONING_EFFORT"
    )
    input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="STRIX_LLM_INPUT_COST_PER_MTOK"
    )
    output_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="STRIX_LLM_OUTPUT_COST_PER_MTOK"
    )
    cached_input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="STRIX_LLM_CACHED_INPUT_COST_PER_MTOK"
    )
    force_required_tool_choice: bool = Field(
        default=False,
        alias="STRIX_FORCE_REQUIRED_TOOL_CHOICE",
    )
    parallel_tool_calls: bool = Field(
        default=False,
        alias="STRIX_PARALLEL_TOOL_CALLS",
    )
    prompt_cache: bool = Field(
        default=True,
        alias="STRIX_PROMPT_CACHE",
    )
    # Providers cache prompts in fixed-size token blocks, so a fully cached prompt
    # can read back up to a block short. 128 covers the largest common size
    # (OpenAI; DeepSeek and GLM use 64, vLLM defaults to 16).
    cache_block_tokens: int = Field(default=128, ge=1, alias="STRIX_CACHE_BLOCK_TOKENS")
    openrouter_sticky_sessions: bool = Field(
        default=False,
        alias="STRIX_OPENROUTER_STICKY_SESSIONS",
    )
    disable_streaming: bool = Field(
        default=False,
        alias="LLM_DISABLE_STREAMING",
    )
    timeout: int = Field(default=300, alias="LLM_TIMEOUT")
    preflight_timeout: int = Field(default=30, ge=1, alias="LLM_PREFLIGHT_TIMEOUT")
    stream_idle_timeout: int = Field(default=300, ge=0, alias="LLM_STREAM_IDLE_TIMEOUT")
    stream_first_event_timeout: int = Field(
        default=120, ge=0, alias="LLM_STREAM_FIRST_EVENT_TIMEOUT"
    )
    stream_total_timeout: int = Field(default=600, ge=0, alias="LLM_STREAM_TOTAL_TIMEOUT")
    max_tool_calls_per_turn: int = Field(
        default=32,
        ge=0,
        alias="LLM_MAX_TOOL_CALLS_PER_TURN",
    )

    @field_validator("api_type", "reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)

    @field_validator("subagent_reasoning_effort", mode="before")
    @classmethod
    def _normalize_optional_effort(cls, value: object) -> object:
        value = _lowercase(value)
        return None if value == "" else value


class DedupeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="STRIX_DEDUPE_MODEL")
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        alias="STRIX_DEDUPE_REASONING_EFFORT",
    )
    api_key: str | None = Field(default=None, alias="DEDUPE_LLM_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="DEDUPE_LLM_API_BASE")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_BODY",
        repr=False,
    )

    @field_validator("reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class ActionApprovalSettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=False, alias="STRIX_ACTION_APPROVALS")
    mode: Literal["auto", "ask"] = Field(default="ask", alias="STRIX_ACTION_APPROVAL_MODE")
    model: str | None = Field(default=None, alias="STRIX_ACTION_APPROVAL_MODEL")
    timeout_seconds: float = Field(
        default=300, gt=0, allow_inf_nan=False, alias="STRIX_ACTION_APPROVAL_TIMEOUT_SECONDS"
    )
    on_timeout: Literal["block", "allow"] = Field(
        default="block", alias="STRIX_ACTION_APPROVAL_ON_TIMEOUT"
    )
    api_key: str | None = Field(default=None, alias="ACTION_APPROVAL_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="ACTION_APPROVAL_API_BASE")

    @field_validator("mode", "on_timeout", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class ContextSettings(BaseSettings):
    """Context-window management: per-tool-output caps and history compaction."""

    model_config = _BASE_CONFIG

    auto_compact: bool = Field(default=True, alias="STRIX_CONTEXT_AUTO_COMPACT")
    compact_buffer_tokens: int = Field(default=20_000, gt=0, alias="STRIX_CONTEXT_BUFFER_TOKENS")
    keep_tokens: int = Field(default=8_000, gt=0, alias="STRIX_CONTEXT_KEEP_TOKENS")
    fallback_context_tokens: int = Field(
        default=200_000, gt=0, alias="STRIX_CONTEXT_FALLBACK_TOKENS"
    )
    summary_max_tokens: int = Field(default=4_096, gt=0, alias="STRIX_CONTEXT_SUMMARY_TOKENS")
    tool_output_max_tokens: int = Field(default=8_000, gt=0, alias="STRIX_TOOL_OUTPUT_MAX_TOKENS")
    tool_output_max_lines: int = Field(default=2_000, gt=0, alias="STRIX_TOOL_OUTPUT_MAX_LINES")
    # Floor above the truncation-notice size so a preview always fits.
    tool_output_max_bytes: int = Field(
        default=50 * 1024, ge=1024, alias="STRIX_TOOL_OUTPUT_MAX_BYTES"
    )


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        default="ghcr.io/usestrix/strix-sandbox:1.4.2",
        alias="STRIX_IMAGE",
    )
    backend: str = Field(default="docker", alias="STRIX_RUNTIME_BACKEND")
    # Max screenshot/image tool outputs kept live per agent context (0 = none).
    max_context_images: int = Field(default=3, ge=0, alias="STRIX_MAX_CONTEXT_IMAGES")


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=True, alias="STRIX_TELEMETRY")
    run_record_timings: bool = Field(default=False, alias="STRIX_RUN_RECORD_TIMINGS")


WebSearchProvider = Literal["auto", "perplexity", "exa"]
ExaSearchType = Literal["auto", "fast", "instant", "deep-lite", "deep", "deep-reasoning"]


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(
        default=None,
        alias="PERPLEXITY_API_KEY",
        repr=False,
    )
    exa_api_key: str | None = Field(
        default=None,
        alias="EXA_API_KEY",
        repr=False,
    )
    web_search_provider: WebSearchProvider = Field(
        default="auto",
        alias="STRIX_WEB_SEARCH_PROVIDER",
    )
    exa_search_type: ExaSearchType = Field(
        default="auto",
        alias="STRIX_EXA_SEARCH_TYPE",
    )
    exa_num_results: int = Field(
        default=5,
        ge=1,
        le=100,
        alias="STRIX_EXA_NUM_RESULTS",
    )
    postman_api_key: str | None = Field(
        default=None,
        alias="POSTMAN_API_KEY",
        repr=False,
    )


class ViewerSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Base URL of the Strix relay the local viewer proxies to for email
    # verification and encrypted report delivery. The browser never talks to
    # the relay directly; the local server is the only caller.
    app_url: str = Field(default="https://app.strix.ai", alias="STRIX_APP_URL")


class ClaudeCodeSettings(BaseSettings):
    """``STRIX_LLM=claude-code/<model>``: headless Claude Code workers (design §1.2)."""

    model_config = _BASE_CONFIG

    binary: str | None = Field(default=None, alias="STRIX_CLAUDE_CODE_BIN")
    # Exported to workers as CLAUDE_CONFIG_DIR (a dedicated login/profile).
    config_dir: str | None = Field(default=None, alias="STRIX_CLAUDE_CODE_CONFIG_DIR")
    max_processes: int = Field(default=12, ge=1, alias="STRIX_CLAUDE_CODE_MAX_PROCESSES")
    # None: wait when interactive, stop when headless.
    on_rate_limit: Literal["wait", "stop"] | None = Field(
        default=None, alias="STRIX_CLAUDE_CODE_ON_RATE_LIMIT"
    )
    rate_limit_max_wait: int = Field(
        default=19_800, ge=0, alias="STRIX_CLAUDE_CODE_RATE_LIMIT_MAX_WAIT"
    )
    cache_ttl: Literal["5m", "1h"] = Field(default="1h", alias="STRIX_CLAUDE_CODE_CACHE_TTL")
    # "auto" or a token threshold of at least 100k.
    autocompact: str = Field(default="auto", alias="STRIX_CLAUDE_CODE_AUTOCOMPACT")
    cost: Literal["list", "zero"] = Field(default="list", alias="STRIX_CLAUDE_CODE_COST")
    allow_api_key: bool = Field(default=False, alias="STRIX_CLAUDE_CODE_ALLOW_API_KEY")

    @field_validator("on_rate_limit", "cache_ttl", "cost", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        value = _lowercase(value)
        return None if value == "" else value

    @field_validator("autocompact", mode="before")
    @classmethod
    def _validate_autocompact(cls, value: object) -> str:
        text = str(value).strip().lower()
        if text == "auto":
            return text
        if not text.isdigit() or int(text) < 100_000:
            raise ValueError("STRIX_CLAUDE_CODE_AUTOCOMPACT must be 'auto' or >= 100000")
        return str(int(text))


class OnePasswordSettings(BaseSettings):
    """Host-side 1Password service-account integration for authenticated testing."""

    model_config = _BASE_CONFIG

    enabled: bool | None = Field(default=None, alias="STRIX_OP_ENABLED")
    service_account_token: str | None = Field(
        default=None,
        alias="OP_SERVICE_ACCOUNT_TOKEN",
        repr=False,
    )
    vaults: str | None = Field(default=None, alias="STRIX_OP_VAULTS")
    binary: str | None = Field(default=None, alias="STRIX_OP_BIN")
    timeout: float = Field(default=30.0, gt=0, allow_inf_nan=False, alias="STRIX_OP_TIMEOUT")

    @field_validator("enabled", mode="before")
    @classmethod
    def _normalize_optional_bool(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @property
    def is_enabled(self) -> bool:
        """Enabled when ``STRIX_OP_ENABLED`` is true, or, while it is unset, when both a
        token and a ``STRIX_OP_VAULTS`` allow-list are set. A token alone (exported for
        other tools) never turns the integration on, so it cannot fail a scan."""
        if self.enabled is not None:
            return self.enabled
        return bool((self.service_account_token or "").strip()) and bool(self.allowed_vaults)

    @property
    def allowed_vaults(self) -> tuple[str, ...]:
        """Deduplicated allow-list of vault names or IDs from ``STRIX_OP_VAULTS``."""
        raw = (self.vaults or "").strip()
        if not raw:
            return ()
        seen: set[str] = set()
        result: list[str] = []
        for entry in raw.split(","):
            item = entry.strip()
            if item and item not in seen:
                seen.add(item)
                result.append(item)
        return tuple(result)


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    dedupe: DedupeSettings = Field(default_factory=DedupeSettings)
    action_approvals: ActionApprovalSettings = Field(default_factory=ActionApprovalSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    context: ContextSettings = Field(default_factory=ContextSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
    viewer: ViewerSettings = Field(default_factory=ViewerSettings)
    claude_code: ClaudeCodeSettings = Field(default_factory=ClaudeCodeSettings)
    onepassword: OnePasswordSettings = Field(default_factory=OnePasswordSettings)
