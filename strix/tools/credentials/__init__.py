"""Agent FunctionTools for 1Password-backed authenticated testing."""

from strix.tools.credentials.tools import (
    CREDENTIAL_TOOLS,
    credentials_fill_browser,
    credentials_list,
    credentials_setup_test_passkey,
    credentials_totp,
)


__all__ = [
    "CREDENTIAL_TOOLS",
    "credentials_fill_browser",
    "credentials_list",
    "credentials_setup_test_passkey",
    "credentials_totp",
]
