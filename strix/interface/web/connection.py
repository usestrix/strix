"""The model connection chosen on the start page, as environment variables.

A connection is only tried in a child process (``model_check``). The SDKs keep
keys, headers and endpoints in process-wide state, so trying a second provider
here could send it the first one's key. This process takes the connection over
once, right before the scan starts.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from strix.config.loader import (
    forget_connection,
    llm_env_names,
    load_settings,
    reload_settings,
)
from strix.config.models import (
    _credentials_route,  # pyright: ignore[reportPrivateUsage]
    is_bedrock_route,
)


if TYPE_CHECKING:
    from collections.abc import Mapping, MutableMapping

    from strix.config import Settings


_CONNECTION_NAMES = tuple(
    name for field in ("model", "api_key", "api_base") for name in llm_env_names(field)
)
# Each of these wins over AWS_PROFILE, so choosing a profile has to remove them.
_AWS_OVERRIDES = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_PROFILE_NAME",
    "AWS_ROLE_NAME",
    "AWS_WEB_IDENTITY_TOKEN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
)
_MANAGED = (
    *_CONNECTION_NAMES,
    *_AWS_OVERRIDES,
    "LLM_EXTRA_HEADERS",
    "LLM_EXTRA_BODY",
    "STRIX_EFFORT_LLMS",
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_REGION_NAME",
)


_OTHER_KEYS = frozenset(
    {
        "DEDUPE_LLM_API_KEY",
        "ACTION_APPROVAL_API_KEY",
        "EXA_API_KEY",
        "PERPLEXITY_API_KEY",
        "POSTMAN_API_KEY",
    }
)


_AWS_SECRETS = frozenset({"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK"})


def is_credential(name: str) -> bool:
    return name.upper() in _OTHER_KEYS | _AWS_SECRETS or _is_provider_key(name)


def _is_provider_key(name: str) -> bool:
    name = name.upper()
    return name.endswith(("_API_KEY", "_AUTH_TOKEN")) and name not in _OTHER_KEYS


@dataclass(frozen=True)
class Connection:
    model: str
    api_key: str = ""
    api_base: str = ""
    aws_profile: str = ""
    aws_region: str = ""

    def __repr__(self) -> str:
        return f"Connection(model={self.model!r})"

    def same_endpoint(self, other: Connection) -> bool:
        """Whether the other connection's key and headers may be sent here too."""
        if not other.model:
            # A key without a model names no provider, but with an address it has one owner.
            return bool(other.api_base) and self.api_base == other.api_base
        return (
            bool(self.model)
            and _credentials_route(self.model) == _credentials_route(other.model)
            and self.api_base == other.api_base
        )


def configured_connection() -> Connection:
    """What the shell and the config file say."""
    llm = load_settings().llm
    return Connection(
        model=(llm.model or "").strip(),
        api_key=llm.api_key or "",
        api_base=(llm.api_base or "").strip(),
        aws_profile=os.environ.get("AWS_PROFILE", ""),
        aws_region=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION", ""),
    )


def with_known_key(wanted: Connection, known: Connection, startup: Mapping[str, str]) -> Connection:
    """Fill in a key left blank, but only one that belongs to the same endpoint."""
    if wanted.api_key:
        return wanted
    if wanted.aws_profile and wanted.aws_profile != known.aws_profile:
        return wanted  # Bedrock would use the key instead of the profile.
    if wanted.same_endpoint(known):
        return replace(wanted, api_key=known.api_key)
    # Next to an address in the shell, OPENAI_API_KEY is the key of that address.
    addresses = {name for name in startup if name.upper() in llm_env_names("api_base")}
    if (
        _credentials_route(wanted.model) == "openai"
        and not (wanted.api_base or known.api_base)
        and not addresses
    ):
        return replace(wanted, api_key=startup.get("OPENAI_API_KEY", ""))
    return wanted


def side_model_problem(wanted: Connection, configured: Connection, settings: Settings) -> str:
    """Why a side model would send the new main key to somebody else, if it would.

    A side model without a key of its own uses the main one.
    """
    if not wanted.api_key or wanted.same_endpoint(configured):
        return ""
    dedupe, approval = settings.dedupe, settings.action_approvals
    sides = [
        (
            "DEDUPE_LLM_API_KEY",
            dedupe.api_key,
            dedupe.model,
            dedupe.api_base if dedupe.model else "",
        ),
        ("ACTION_APPROVAL_API_KEY", approval.api_key, approval.model, approval.api_base),
    ]
    for name, key, model, api_base in sides:
        side = Connection(model=model or wanted.model, api_base=api_base or wanted.api_base)
        if not key and not side.same_endpoint(wanted):
            return (
                f"{side.model} is set for another task and would get this key, although it "
                f"belongs to another provider. Quit, set {name} and start again."
            )
    return ""


def connection_env(
    wanted: Connection, configured: Connection, startup: Mapping[str, str]
) -> dict[str, str]:
    """The environment ``strix`` would have been started with for this connection.

    Empty values are set on purpose: they win over the config file.
    """
    if wanted == configured:
        return dict(startup)
    hidden = set(_CONNECTION_NAMES)
    changes = {
        "STRIX_LLM": wanted.model,
        "LLM_API_KEY": wanted.api_key,
        "LLM_API_BASE": wanted.api_base,
    }
    if not wanted.same_endpoint(configured):
        hidden |= {"LLM_EXTRA_HEADERS", "LLM_EXTRA_BODY", "STRIX_EFFORT_LLMS"}
        changes |= {"LLM_EXTRA_HEADERS": "{}", "LLM_EXTRA_BODY": "{}", "STRIX_EFFORT_LLMS": ""}
        if wanted.api_base and not wanted.api_key:
            # The SDKs would send the provider's key from the shell to the new address.
            hidden |= {name.upper() for name in startup if _is_provider_key(name)}
    if is_bedrock_route(wanted.model):
        if wanted.aws_profile and wanted.aws_profile != startup.get("AWS_PROFILE"):
            hidden |= set(_AWS_OVERRIDES)
            changes["AWS_PROFILE"] = wanted.aws_profile
        if wanted.aws_region:
            changes |= {"AWS_REGION": wanted.aws_region, "AWS_REGION_NAME": wanted.aws_region}
    kept = {name: value for name, value in startup.items() if name.upper() not in hidden}
    return kept | changes


def without_credentials(environment: Mapping[str, str]) -> dict[str, str]:
    """For a process that is started before anybody chose a connection."""
    return {
        name: value
        for name, value in environment.items()
        if not (name.upper() in _MANAGED or name.upper().startswith("AWS_") or is_credential(name))
    }


def forget(startup: MutableMapping[str, str]) -> bool:
    """Drop model, key and address here and in the settings file.

    AWS settings stay: they belong to this computer. Returns whether the shell sets some
    of it, because then it comes back with the next start.
    """
    names = {*_CONNECTION_NAMES, "LLM_EXTRA_HEADERS", "LLM_EXTRA_BODY", "STRIX_EFFORT_LLMS"}
    settings = load_settings()
    sides = (settings.dedupe.model, settings.action_approvals.model)
    kept = {f"{_credentials_route(model)}_API_KEY".upper() for model in sides if model}
    dropped = {
        name
        for name in (*startup, *os.environ)
        if name.upper() in names or (_is_provider_key(name) and name.upper() not in kept)
    }
    from_shell = any(name in startup for name in dropped)
    for name in dropped:
        startup.pop(name, None)
        os.environ.pop(name, None)
    forget_connection()
    return from_shell


def adopt(environment: Mapping[str, str]) -> None:
    """Make the checked connection the one of this process."""
    for name in list(os.environ):
        if (name.upper() in _MANAGED or _is_provider_key(name)) and name not in environment:
            del os.environ[name]
    for name in _MANAGED:
        if name in environment:
            os.environ[name] = environment[name]
    reload_settings()
