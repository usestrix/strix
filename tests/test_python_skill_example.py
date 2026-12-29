"""The scripted-proxy example agents copy must keep good reads when one fails."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, Any

import strix


if TYPE_CHECKING:
    import pytest


_SKILL = Path(strix.__file__).parent / "skills" / "tooling" / "python.md"


def _example() -> str:
    blocks: list[str] = re.findall(
        r"```python\n(.*?)```", _SKILL.read_text(encoding="utf-8"), re.DOTALL
    )
    return next(block for block in blocks if "asyncio.run(main())" in block)


def test_example_keeps_other_reads_when_one_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def list_requests(**_: Any) -> Any:
        requests = [SimpleNamespace(id=i) for i in ("1", "2", "3", "4")]
        return SimpleNamespace(
            edges=[SimpleNamespace(node=SimpleNamespace(request=r)) for r in requests]
        )

    async def view_request(request_id: str, **_: Any) -> Any:
        if request_id == "2":
            raise RuntimeError("proxy timed out")
        if request_id == "3":
            return None
        return SimpleNamespace(request=SimpleNamespace(raw=b"POST /api/?id=1 HTTP/1.1"))

    fake = ModuleType("caido_api")
    fake.list_requests = list_requests  # type: ignore[attr-defined]
    fake.view_request = view_request  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "caido_api", fake)

    exec(compile(_example(), str(_SKILL), "exec"), {"__name__": "__main__"})  # noqa: S102

    out = capsys.readouterr().out
    assert "['1', '4']" in out
    assert "2 unreadable" in out
    assert "proxy timed out" in out
