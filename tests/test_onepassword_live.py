"""Opt-in live metadata-only contract tests against the real ``op`` CLI.

Runs ONLY when explicitly selected with ``-m onepassword_live`` AND both
``OP_SERVICE_ACCOUNT_TOKEN`` and ``STRIX_OP_VAULTS`` are set in the environment:

    uv run --no-sync pytest tests/test_onepassword_live.py -m onepassword_live -q

Never fetches, prints, or logs any secret values — only vault and item metadata.
"""

from __future__ import annotations

import os

import pytest

from strix.config.settings import OnePasswordSettings
from strix.credentials.config import OnePasswordConfigError, resolve_op_binary
from strix.credentials.op_client import OnePasswordAuthError, OnePasswordClient


pytestmark = pytest.mark.onepassword_live


def _selected(config: pytest.Config) -> bool:
    return "onepassword_live" in str(config.getoption("-m") or "")


@pytest.fixture
def live_op_client(pytestconfig: pytest.Config) -> OnePasswordClient:
    if not _selected(pytestconfig):
        pytest.skip("live 1Password tests run only with -m onepassword_live")
    token = os.environ.get("OP_SERVICE_ACCOUNT_TOKEN", "").strip()
    vaults = os.environ.get("STRIX_OP_VAULTS", "").strip()
    if not token or not vaults:
        pytest.skip("Set OP_SERVICE_ACCOUNT_TOKEN and STRIX_OP_VAULTS to run live op tests")
    settings = OnePasswordSettings(
        enabled=True,
        service_account_token=token,
        vaults=vaults,
        binary=os.environ.get("STRIX_OP_BIN"),
    )
    try:
        resolve_op_binary(settings)
    except OnePasswordConfigError as exc:
        pytest.skip(str(exc))
    return OnePasswordClient(settings)


@pytest.mark.asyncio
async def test_live_op_lists_allowed_vaults_and_item_metadata_only(
    live_op_client: OnePasswordClient,
) -> None:
    try:
        vaults = await live_op_client.list_vaults()
    except OnePasswordAuthError as exc:
        pytest.skip(f"1Password service account is not active: {exc}")

    assert isinstance(vaults, tuple)
    items = await live_op_client.list_items()
    for item in items:
        payload = item.to_dict()
        assert "id" in payload
        assert "title" in payload
        assert "fields" in payload
        for field in payload["fields"]:
            assert "value" not in field
            assert "totp" not in field
