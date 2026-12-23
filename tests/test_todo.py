# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.tools.todo import tools
from strix.tools.todo.tools import _coerce_priority, create_todo


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _isolate_store() -> Any:
    tools._todos_storage.clear()
    yield
    tools._todos_storage.clear()


async def _create(todos: list[Any], agent_id: str = "root") -> dict[str, Any]:
    ctx = ToolContext(
        context={"agent_id": agent_id},
        tool_name="create_todo",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    raw = await create_todo.on_invoke_tool(ctx, json.dumps({"todos": json.dumps(todos)}))
    return json.loads(raw)  # type: ignore[no-any-return]


def test_unknown_priority_falls_back_to_normal() -> None:
    assert _coerce_priority("medium") == "normal"
    assert _coerce_priority("urgent") == "normal"
    assert _coerce_priority("high") == "high"


@pytest.mark.asyncio
async def test_one_bad_priority_no_longer_discards_the_batch() -> None:
    result = await _create(
        [
            {"title": "Recon", "priority": "medium"},
            {"title": "Probe /admin", "priority": "sky-high"},
            {"title": "Report"},
        ]
    )

    assert result["success"] is True
    assert result["created_count"] == 3
    by_title = {c["title"]: c["priority"] for c in result["created"]}
    assert by_title["Recon"] == "normal"
    assert by_title["Probe /admin"] == "normal"
    assert by_title["Report"] == "normal"


@pytest.mark.asyncio
async def test_duplicate_titles_within_a_batch_are_skipped() -> None:
    result = await _create(
        [
            {"title": "Subdomain enumeration"},
            {"title": "Content discovery"},
            {"title": "Subdomain enumeration"},
            {"title": "content discovery"},
        ]
    )

    assert result["created_count"] == 2
    assert {c["title"] for c in result["created"]} == {
        "Subdomain enumeration",
        "Content discovery",
    }
    assert len(result["skipped"]) == 2
    assert all(s["reason"] == "duplicate title" for s in result["skipped"])


@pytest.mark.asyncio
async def test_a_title_already_on_the_list_is_not_created_again() -> None:
    await _create([{"title": "Crawl with katana"}])
    result = await _create([{"title": "crawl with katana"}, {"title": "JS analysis"}])

    assert [c["title"] for c in result["created"]] == ["JS analysis"]
    assert [s["title"] for s in result["skipped"]] == ["crawl with katana"]
    assert result["total_count"] == 2


def test_coerce_never_raises() -> None:
    assert _coerce_priority("nonsense") == "normal"
    assert _coerce_priority(None) == "normal"
    assert _coerce_priority("high") == "high"
    for value in (2, ["high"], {"p": 1}, True):
        assert _coerce_priority(value) == "normal"  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_non_string_priority_does_not_fail_the_batch() -> None:
    result = await _create(
        [
            {"title": "Recon", "priority": 2},
            {"title": "Probe", "priority": ["high"]},
            {"title": "Report"},
        ]
    )

    assert result["success"] is True
    assert result["created_count"] == 3
    assert {c["priority"] for c in result["created"]} == {"normal"}


async def _call(tool: Any, agent_id: str = "root", **arguments: Any) -> dict[str, Any]:
    ctx = ToolContext(
        context={"agent_id": agent_id},
        tool_name=tool.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    return json.loads(await tool.on_invoke_tool(ctx, json.dumps(arguments)))  # type: ignore[no-any-return]


@pytest.fixture
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(tools, "_todos_path", None)
    tools.hydrate_todos_from_disk(tmp_path)
    return tmp_path


async def test_a_resumed_scan_finds_the_todos_of_every_agent(state_dir: Path) -> None:
    first = (await _create([{"title": "Probe /admin", "priority": "high"}]))["created"][0]
    await _create([{"title": "Check the login"}], agent_id="child")
    await _call(tools.mark_todo_done, todo_ids=json.dumps([first["todo_id"]]))

    tools._todos_storage.clear()
    tools.hydrate_todos_from_disk(state_dir)

    (mine,) = (await _call(tools.list_todos))["todos"]
    assert (mine["title"], mine["status"], mine["priority"]) == ("Probe /admin", "done", "high")
    assert mine["completed_at"]
    assert [t["title"] for t in (await _call(tools.list_todos, "child"))["todos"]] == [
        "Check the login"
    ]
    assert [file.name for file in state_dir.iterdir()] == ["todos.json"]


@pytest.mark.parametrize("content", ["{broken", "[]", '{"root": ["no object"], "child": 3}'])
async def test_a_damaged_file_starts_an_empty_list(state_dir: Path, content: str) -> None:
    (state_dir / "todos.json").write_text(content, encoding="utf-8")
    tools.hydrate_todos_from_disk(state_dir)
    assert (await _call(tools.list_todos))["todos"] == []
    assert (await _create([{"title": "Recon"}]))["created_count"] == 1


async def test_an_agent_cannot_change_the_todos_of_another() -> None:
    todo_id = (await _create([{"title": "Recon"}]))["created"][0]["todo_id"]
    ids = json.dumps([todo_id])
    for tool in (tools.mark_todo_done, tools.mark_todo_pending, tools.delete_todo):
        assert (await _call(tool, "child", todo_ids=ids))["success"] is False
    assert (await _call(tools.list_todos))["todos"][0]["status"] == "pending"


async def test_one_wrong_id_does_not_stop_the_others() -> None:
    created = (await _create([{"title": "One"}, {"title": "Two"}]))["created"]
    one, two = (entry["todo_id"] for entry in created)

    marked = await _call(tools.mark_todo_done, todo_ids=json.dumps([one, "nope"]))
    assert (marked["success"], marked["marked"]) == (False, [one])
    assert marked["errors"][0]["todo_id"] == "nope"

    reset = await _call(tools.mark_todo_pending, todo_ids=f"{one}, {two}")
    assert reset["marked"] == [one, two]
    assert all(todo["completed_at"] is None for todo in reset["todos"])

    deleted = await _call(tools.delete_todo, todo_ids=json.dumps([one, "nope"]))
    assert (deleted["deleted"], deleted["total_count"]) == ([one], 1)


async def test_an_update_changes_only_the_named_fields() -> None:
    todo_id = (await _create([{"title": "Recon", "description": "ports", "priority": "low"}]))[
        "created"
    ][0]["todo_id"]

    updates = [
        {"todo_id": todo_id, "status": "in_progress"},
        {"todo_id": todo_id, "status": "finished"},
        {"todo_id": todo_id, "title": " "},
    ]
    result = await _call(tools.update_todo, updates=json.dumps(updates))

    assert result["updated"] == [todo_id]
    assert len(result["errors"]) == 2
    (todo,) = result["todos"]
    assert (todo["title"], todo["description"]) == ("Recon", "ports")
    assert (todo["priority"], todo["status"]) == ("low", "in_progress")


@pytest.mark.parametrize("updates", ["", "{broken", "[]", "[3]", '[{"title": "no id"}]'])
async def test_an_unusable_update_is_answered_with_an_error(updates: str) -> None:
    assert (await _call(tools.update_todo, updates=updates))["success"] is False
