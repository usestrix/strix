"""Tests for the OAST (interactsh) helper placed in every sandbox."""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - runs the generated helper under test
import sys
import textwrap
from typing import TYPE_CHECKING, Any

import pytest

from strix.agents.prompt import render_system_prompt
from strix.core.checks.port_probe import PORT_LIST_PATH, PORT_PROBE_PATH
from strix.core.checks.probe import PROBE_SANDBOX_PATH
from strix.core.checks.source_probe import SOURCE_PROBE_PATH
from strix.core.oast import (
    OAST_CONFIG_SANDBOX_PATH,
    OAST_HELPER_SANDBOX_PATH,
    oast_helper_source,
    oast_sandbox_files,
)
from strix.core.race import RACE_HELPER_SANDBOX_PATH
from strix.core.runner import _with_builtin_helpers


if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="its client is a shell script")

# Stands in for interactsh-client: records its argv, writes the payload file named
# by -psf, then idles like the real client until it is killed.
_FAKE_CLIENT = textwrap.dedent(
    """\
    import json, os, sys, time
    args = sys.argv[1:]
    state = os.path.dirname(args[args.index("-psf") + 1])
    with open(os.path.join(state, "argv.json"), "w") as handle:
        json.dump(args, handle)
    if os.environ.get("FAKE_FAIL"):
        sys.exit(3)
    with open(args[args.index("-psf") + 1], "w") as handle:
        handle.write("c0ffee12345678.oast.fun\\n")
    time.sleep(60)
    """
)


@pytest.fixture
def helper(tmp_path: Path) -> Path:
    state = tmp_path / "oast"
    state.mkdir()
    script = state / "oast.py"
    script.write_text(oast_helper_source(str(state)), encoding="utf-8")
    fake = tmp_path / "fake_client.py"
    fake.write_text(_FAKE_CLIENT, encoding="utf-8")
    launcher = tmp_path / "interactsh-client"
    launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n', encoding="utf-8")
    launcher.chmod(0o755)
    return script


def _run(script: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    environment = {
        **os.environ,
        "STRIX_OAST_CLIENT": str(script.parent.parent / "interactsh-client"),
        "STRIX_OAST_START_TIMEOUT": "10",
        **env,
    }
    return subprocess.run(  # noqa: S603  # nosec B603 - fixed interpreter + generated helper
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=environment,
        check=False,
    )


def _write_hits(script: Path, *entries: dict[str, Any]) -> None:
    with (script.parent / "interactions.jsonl").open("a", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry) + "\n")


def test_start_url_poll_stop_cycle(helper: Path) -> None:
    try:
        started = _run(helper, "start")
        assert started.returncode == 0, started.stdout + started.stderr
        assert started.stdout.strip() == "c0ffee12345678.oast.fun"

        argv = json.loads((helper.parent / "argv.json").read_text())
        assert "-json" in argv
        assert argv[argv.index("-o") + 1] == str(helper.parent / "interactions.jsonl")
        assert "-server" not in argv

        # A second start reuses the running client.
        assert _run(helper, "start").stdout.strip() == "c0ffee12345678.oast.fun"

        url = _run(helper, "url", "SSRF-Avatar")
        assert url.stdout.strip() == "ssrf-avatar.c0ffee12345678.oast.fun"

        none_yet = _run(helper, "poll", "--tag", "ssrf-avatar")
        assert none_yet.returncode == 1
        assert "no interactions for tag ssrf-avatar yet" in none_yet.stdout

        _write_hits(
            helper,
            {
                "protocol": "dns",
                "q-type": "A",
                "full-id": "ssrf-avatar.c0ffee12345678",
                "remote-address": "203.0.113.7",
                "timestamp": "2026-12-11T10:00:00Z",
            },
            {
                "protocol": "http",
                "full-id": "xxe-upload.c0ffee12345678",
                "remote-address": "203.0.113.8",
                "raw-request": "GET /x.dtd HTTP/1.1\r\nHost: xxe-upload.c0ffee12345678.oast.fun",
                "timestamp": "2026-12-11T10:00:05Z",
            },
        )

        tagged = _run(helper, "poll", "--tag", "ssrf-avatar")
        assert tagged.returncode == 0
        assert "DNS A from 203.0.113.7" in tagged.stdout
        assert "xxe-upload" not in tagged.stdout
        assert "1 interaction(s)" in tagged.stdout

        everything = _run(helper, "poll")
        assert "2 interaction(s)" in everything.stdout
        assert "GET /x.dtd HTTP/1.1 Host: xxe-upload" in everything.stdout

        assert _run(helper, "status").returncode == 0
    finally:
        stopped = _run(helper, "stop")
    assert stopped.stdout.strip() == "stopped"
    assert _run(helper, "status").returncode == 1


def test_config_passes_server_and_token(helper: Path) -> None:
    (helper.parent / "config.json").write_text(
        json.dumps({"server": "oast.internal.test", "token": "tok-123"})
    )
    try:
        assert _run(helper, "start").returncode == 0
        argv = json.loads((helper.parent / "argv.json").read_text())
        assert argv[argv.index("-server") + 1] == "oast.internal.test"
        assert argv[argv.index("-token") + 1] == "tok-123"
    finally:
        _run(helper, "stop")


def test_bad_tag_and_failing_client_are_errors(helper: Path) -> None:
    bad = _run(helper, "url", "../etc")
    assert bad.returncode == 2
    assert "tag must be" in bad.stdout

    failed = _run(helper, "start", FAKE_FAIL="1")
    assert failed.returncode == 2
    assert "gave no payload domain" in failed.stdout


def test_missing_client_binary_is_reported(helper: Path, tmp_path: Path) -> None:
    result = _run(helper, "start", STRIX_OAST_CLIENT=str(tmp_path / "missing-client"))
    assert result.returncode == 2
    assert "cannot run" in result.stdout


def test_sandbox_files_carry_helper_and_optional_config() -> None:
    [only_helper] = oast_sandbox_files({})
    assert only_helper["workspace_path"] == OAST_HELPER_SANDBOX_PATH
    assert b"interactsh-client" in only_helper["content"]

    files = oast_sandbox_files({"STRIX_OAST_SERVER": "oast.internal.test", "STRIX_OAST_TOKEN": "t"})
    config = next(f for f in files if f["workspace_path"] == OAST_CONFIG_SANDBOX_PATH)
    assert json.loads(config["content"]) == {"server": "oast.internal.test", "token": "t"}


_PORT_LISTS = [PORT_LIST_PATH.format(count=count) for count in (100, 1000)]


async def test_runner_adds_helper_to_plain_and_awaitable_extra_files() -> None:
    user_file = {"workspace_path": "/workspace/notes.txt", "content": b"x"}

    plain = _with_builtin_helpers([user_file])
    assert isinstance(plain, list)
    assert [f["workspace_path"] for f in plain] == [
        "/workspace/notes.txt",
        OAST_HELPER_SANDBOX_PATH,
        RACE_HELPER_SANDBOX_PATH,
        PROBE_SANDBOX_PATH,
        SOURCE_PROBE_PATH,
        PORT_PROBE_PATH,
        *_PORT_LISTS,
    ]

    async def _later() -> list[dict[str, Any]] | None:
        return [user_file]

    merged = _with_builtin_helpers(_later())
    assert not isinstance(merged, list)
    paths = [f["workspace_path"] for f in (await merged) or []]
    assert paths == [
        "/workspace/notes.txt",
        OAST_HELPER_SANDBOX_PATH,
        RACE_HELPER_SANDBOX_PATH,
        PROBE_SANDBOX_PATH,
        SOURCE_PROBE_PATH,
        PORT_PROBE_PATH,
        *_PORT_LISTS,
    ]

    none = _with_builtin_helpers(None)
    assert isinstance(none, list)
    assert [f["workspace_path"] for f in none] == [
        OAST_HELPER_SANDBOX_PATH,
        RACE_HELPER_SANDBOX_PATH,
        PROBE_SANDBOX_PATH,
        SOURCE_PROBE_PATH,
        PORT_PROBE_PATH,
        *_PORT_LISTS,
    ]


def test_system_prompt_points_to_the_helper() -> None:
    prompt = render_system_prompt(skills=[], is_root=True)
    assert "/workspace/.strix/oast/oast.py url <tag>" in prompt
    assert "oast_interactsh" in prompt


def _helper_matches() -> Any:
    namespace: dict[str, Any] = {}
    source = oast_helper_source("/workspace/.strix/oast")
    exec(compile(source, "oast.py", "exec"), namespace)  # noqa: S102  # nosec B102
    return namespace["_matches"]


@pytest.mark.parametrize(
    ("entry", "tag", "expected"),
    [
        ({"full-id": "a.abc.oast.fun"}, "a", True),
        ({"raw-request": "Host: a.abc.oast.fun"}, "a", True),
        ({"raw-request": "GET /x HTTP/1.1\r\nHost: data.abc.oast.fun"}, "a", False),
        ({"raw-request": "lookup ssrf-1.abc.oast.fun"}, "ssrf-1", True),
        ({"raw-request": "lookup xssrf-1.abc.oast.fun"}, "ssrf-1", False),
    ],
)
def test_tag_matches_only_at_a_label_start(entry: dict[str, str], tag: str, expected: bool) -> None:
    assert _helper_matches()(entry, tag) is expected
