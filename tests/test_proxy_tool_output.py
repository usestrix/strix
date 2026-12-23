"""What the proxy tools tell an agent, to the letter.

The proxy behind the tools may change, its output may not: prompts, skills and
other tools rely on it. ``proxy_tool_output.json`` was written before the tools
got an interface of their own. Write it anew with ``UPDATE_PROXY_OUTPUT=1``.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, cast

from agents.tool_context import ToolContext

from strix.tools.proxy import tools
from strix.tools.proxy.caido_backend import CaidoBackend
from tests.proxy_fakes import FakeSdkClient


_EXPECTED = Path(__file__).with_name("proxy_tool_output.json")
_CALLS: list[tuple[Any, dict[str, Any]]] = [
    (tools.list_requests, {}),
    (
        tools.list_requests,
        {
            "httpql_filter": 'req.host.eq:"shop.test"',
            "first": 2,
            "after": "c0",
            "sort_by": "status_code",
            "sort_order": "asc",
            "scope_id": "5",
        },
    ),
    (tools.view_request, {"request_id": "1"}),
    (tools.view_request, {"request_id": "1", "part": "response"}),
    (tools.view_request, {"request_id": "1", "part": "response", "search_pattern": "hel+o"}),
    (tools.view_request, {"request_id": "2", "part": "response"}),
    (tools.view_request, {"request_id": "404"}),
    (tools.repeat_request, {"request_id": "1", "modifications": {"params": {"full": "0"}}}),
    (tools.repeat_request, {"request_id": "404"}),
    (tools.target_health, {}),
    (tools.target_health, {"host": "shop.test", "window": 20}),
    (tools.list_sitemap, {}),
    (tools.list_sitemap, {"parent_id": "1", "depth": "ALL", "page": 2}),
    (tools.view_sitemap_entry, {"entry_id": "1"}),
    (tools.view_sitemap_entry, {"entry_id": "404"}),
    (tools.scope_rules, {"action": "list"}),
    (tools.scope_rules, {"action": "get", "scope_id": "5"}),
    (tools.scope_rules, {"action": "get", "scope_id": "404"}),
    (tools.scope_rules, {"action": "create", "scope_name": "new", "allowlist": ["a.test"]}),
    (tools.scope_rules, {"action": "update", "scope_id": "5", "scope_name": "other"}),
    (tools.scope_rules, {"action": "delete", "scope_id": "5"}),
]


async def _outputs() -> list[dict[str, Any]]:
    results = []
    for tool, arguments in _CALLS:
        client = FakeSdkClient()
        encoded = json.dumps(arguments)
        ctx = ToolContext(
            {"caido_client": CaidoBackend(cast("Any", client))},
            tool_name=tool.name,
            tool_call_id="c1",
            tool_arguments=encoded,
        )
        said = str(await tool.on_invoke_tool(ctx, encoded))
        results.append(
            {
                "tool": tool.name,
                "arguments": arguments,
                "listed": client.listed,
                "sent": [raw.decode() for raw in client.sent],
                "output": re.sub(r'"elapsed_ms": \d+', '"elapsed_ms": 0', said),
            }
        )
    return json.loads(json.dumps(results))  # type: ignore[no-any-return]


async def test_the_tools_say_the_same_as_before() -> None:
    got = await _outputs()
    if os.environ.get("UPDATE_PROXY_OUTPUT"):
        _EXPECTED.write_text(json.dumps(got, indent=1) + "\n", encoding="utf-8")

    assert got == json.loads(_EXPECTED.read_text(encoding="utf-8"))
