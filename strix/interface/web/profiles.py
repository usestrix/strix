"""Test accounts typed into the start page, kept as an auth profile file like ``--auth-profile``.

The file is what a resumed run reads again, so it holds the passwords. It lies outside the
run folder, which people share, and only its owner can read it.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, cast

import yaml
from pydantic import ValidationError

from strix.core.auth_profiles import (
    AuthProfile,
    _format_validation_error,  # pyright: ignore[reportPrivateUsage]
)
from strix.core.secrets_vault import MIN_SECRET_CHARS, totp_code
from strix.utils.secret_files import write_secret_text


_TEXT_FIELDS = (
    "name",
    "role",
    "login_url",
    "username",
    "password",
    "totp_secret",
    "notes",
    "session_check_url",
    "session_check_contains",
)
MAX_PROFILES = 20
_SECRET_FIELDS = ("password", "totp_secret")
_MAX_TEXT = 8192


def _pairs(text: str, separator: str, label: str) -> dict[str, str]:
    """``Name: value`` or ``name=value`` lines."""
    pairs: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        name, found, value = line.partition(separator)
        name, value = name.strip(), value.strip()
        # The line is not repeated: it holds a secret.
        if not found or not name or not value:
            raise ValueError(f"{label}, line {number}: write name{separator}value")
        if name in pairs:
            raise ValueError(f"{label}, line {number}: {name} is there twice")
        pairs[name] = value
    return pairs


def _profile(entry: object, number: int) -> AuthProfile:
    if not isinstance(entry, dict):
        raise TypeError("a test account must be an object")
    fields = cast("dict[str, object]", entry)
    if unknown := fields.keys() - {*_TEXT_FIELDS, "headers", "cookies"}:
        raise ValueError(f"unknown field of a test account: {min(unknown)}")
    texts: dict[str, str] = {}
    for name, value in fields.items():
        if not isinstance(value, str) or len(value) > _MAX_TEXT:
            raise ValueError(f"Test account {number}: {name} is not a text or too long")
        if value.strip():
            texts[name] = value
    if "name" not in texts:
        raise ValueError(f"Test account {number}: enter a name")
    label = f"Test account {texts['name'].strip()}"
    # It would be stored without the space, and the login would fail without a reason.
    if (password := texts.get("password", "")) != password.strip():
        raise ValueError(f"{label}: the password starts or ends with a space")
    data: dict[str, Any] = {name: texts[name] for name in _TEXT_FIELDS if name in texts}
    for name, separator in (("headers", ":"), ("cookies", "=")):
        if name in texts:
            data[name] = _pairs(texts[name], separator, f"{label}, {name}")
    try:
        profile = AuthProfile.model_validate(data)
    except ValidationError as error:
        raise ValueError(f"{label}: {_format_validation_error(error)}") from None
    if profile.totp_secret:
        try:
            totp_code(profile.totp_secret)
        except ValueError:  # binascii.Error is one
            raise ValueError(f"{label}: the TOTP secret is not valid base32") from None
    return profile


def profiles_from_page(entries: object) -> list[AuthProfile]:
    """Check the accounts of the form. Errors never repeat a secret."""
    if not isinstance(entries, list):
        raise TypeError("auth_profiles must be a list")
    listed = cast("list[object]", entries)
    if len(listed) > MAX_PROFILES:
        raise ValueError(f"At most {MAX_PROFILES} test accounts are possible")
    profiles = [_profile(entry, number) for number, entry in enumerate(listed, 1)]
    _refuse_readable_secrets(profiles)
    return profiles


def _refuse_readable_secrets(profiles: list[AuthProfile]) -> None:
    """A secret typed into a field that the agents read would be stored as it is."""
    secrets = {
        secret
        for profile in profiles
        for secret in (
            *(getattr(profile, name) for name in _SECRET_FIELDS),
            *profile.headers.values(),
            *profile.cookies.values(),
        )
        if len(secret) >= MIN_SECRET_CHARS
    }
    for profile in profiles:
        for name in _TEXT_FIELDS:
            # Demo accounts often have the user name as the password.
            if name in (*_SECRET_FIELDS, "name", "username"):
                continue
            if any(secret in getattr(profile, name) for secret in secrets):
                raise ValueError(
                    f"Test account {profile.name}: {name} contains a secret, "
                    "and the agents read that field"
                )


def save_profiles(profiles: list[AuthProfile]) -> Path:
    folder = Path.home() / ".strix" / "auth-profiles"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    folder.chmod(0o700)
    path = folder / f"{uuid.uuid4().hex}.yaml"
    data = {"profiles": [profile.model_dump(exclude_defaults=True) for profile in profiles]}
    write_secret_text(path, yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    return path


__all__ = ["MAX_PROFILES", "profiles_from_page", "save_profiles"]
