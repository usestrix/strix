#!/usr/bin/env python3
"""Fake ``claude -p`` speaking stream-json, driven by a scenario (stdlib only).

Point ``STRIX_CLAUDE_CODE_BIN`` (or a test's argv) at this file and describe the run in
``FAKE_CLAUDE_SCENARIO``: inline JSON, or a path to a JSON file::

    {"session_id": "...", "model": "...", "version": "...", "steps": [ {...}, ... ]}

Steps run in order. Lines Strix writes are read on demand; a line that does not match
what a step waits for is kept in an inbox for later steps.

``expect``        wait for a Strix line: ``{"type": "user"|"control_request",
                  "subtype"?, "match"?: {...subset}}``. A control request is answered
                  with ``"respond"`` (default ``{}``) or ``"error"``; ``"respond": null``
                  leaves it unanswered.
``init``          emit ``system/init`` (fields override the defaults).
``assistant``     emit an assistant message: ``{"content": [...], "id"?, "usage"?}``
                  (``usage`` defaults to 10 input / 5 output tokens).
``result``        emit a ``result`` (fields override a successful default).
``emit``          emit ``"message"`` verbatim (``"$SESSION"`` strings are substituted).
``raw``           write ``"text"`` as one raw stdout line (no JSON encoding).
``big``           emit an assistant text block of ``"bytes"`` characters.
``control``       send ``"requests"`` (``[{"subtype", ...fields, "expect"?: {...}}]``)
                  all at once, collect every reply in any order, check each against its
                  ``expect`` subset, then emit ``system/fake_report`` with the arrival
                  ``order`` and the ``responses``.
``reply_controls`` read ``"count"`` control requests from Strix, then answer them (in
                  reverse order when ``"reverse"``) with ``{"echo": <subtype>, ...}``.
``wait_interrupt`` wait for an ``interrupt`` request, answer ``{"still_queued": []}``,
                  emit the CLI's interrupted user line and an interrupted ``result``.
``sleep``         sleep ``"seconds"``.
``spawn_child``   start a long-lived child in this process group; report its pid in
                  ``system/fake_child``.
``ignore_sigterm`` ignore SIGTERM from here on.
``exit``          write ``"stderr"`` and exit with ``"code"`` immediately.
``hang``          block forever (ignores stdin EOF).

A scenario with ``"by_prompt": {marker: scenario, ...}`` runs the scenario whose
marker appears in the ``--system-prompt-file`` (one fake per agent of a graph).

The session id is the scenario's ``session_id``, else the ``--session-id`` argument,
else a fixed default.

``match``/``expect`` subsets recurse into objects; lists must have the same length and
match element-wise.

After the last step the fake drains stdin and exits 0 at EOF, like the real CLI.
Assertion failures exit 3 with a message on stderr. If ``FAKE_CLAUDE_RECORD`` is set,
argv, cwd and selected env vars are written there as JSON at startup. If
``FAKE_CLAUDE_INBOX_LOG`` is set, every line Strix writes is appended to it.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, NoReturn


SESSION_ID = "00000000-0000-4000-8000-000000000001"
MODEL = "claude-haiku-4-5-20251001"
VERSION = "2.1.331"

_inbox: deque[dict[str, Any]] = deque()
_scenario: dict[str, Any] = {}


def _fail(message: str, code: int = 3) -> NoReturn:
    sys.stderr.write(f"FAKE_CLAUDE ASSERTION: {message}\n")
    sys.stderr.flush()
    os._exit(code)


def _subst(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("$SESSION", _scenario.get("session_id", SESSION_ID))
    if isinstance(value, list):
        return [_subst(v) for v in value]
    if isinstance(value, dict):
        return {k: _subst(v) for k, v in value.items()}
    return value


def _out(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(_subst(message)) + "\n")
    sys.stdout.flush()


def _read_line() -> dict[str, Any] | None:
    line = sys.stdin.readline()
    if not line:
        return None
    log = os.environ.get("FAKE_CLAUDE_INBOX_LOG")
    if log:
        with Path(log).open("a", encoding="utf-8") as handle:
            handle.write(line if line.endswith("\n") else line + "\n")
    try:
        data: Any = json.loads(line)
    except json.JSONDecodeError:
        _fail(f"Strix wrote a non-JSON line: {line[:200]!r}")
    if not isinstance(data, dict):
        _fail(f"Strix wrote a non-object line: {line[:200]!r}")
    return dict(data)


def _subset(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            k in actual and _subset(v, actual[k]) for k, v in expected.items()
        )
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(expected) == len(actual)
            and all(_subset(e, a) for e, a in zip(expected, actual, strict=True))
        )
    return bool(expected == actual)


def _take(predicate: Any, what: str) -> dict[str, Any]:
    for item in list(_inbox):
        if predicate(item):
            _inbox.remove(item)
            return item
    while True:
        line = _read_line()
        if line is None:
            _fail(f"stdin closed while waiting for {what}", code=4)
        if predicate(line):
            return line
        _inbox.append(line)


def _is_control(item: dict[str, Any], subtype: str | None = None) -> bool:
    if item.get("type") != "control_request":
        return False
    return subtype is None or item.get("request", {}).get("subtype") == subtype


def _success(request_id: str, response: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "control_response",
        "response": {"subtype": "success", "request_id": request_id, "response": response},
    }


def _init(step: dict[str, Any]) -> dict[str, Any]:
    message = {
        "type": "system",
        "subtype": "init",
        "session_id": _scenario.get("session_id", SESSION_ID),
        "model": _scenario.get("model", MODEL),
        "tools": ["mcp__strix__exec_command", "mcp__strix__finish_scan"],
        "mcp_servers": [{"name": "strix", "status": "connected", "source": "sdk"}],
        "permissionMode": "default",
        "claude_code_version": _scenario.get("version", VERSION),
        "cwd": str(Path.cwd()),
    }
    message.update({k: v for k, v in step.items() if k != "op"})
    return message


def _result(step: dict[str, Any]) -> dict[str, Any]:
    message = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "stop_reason": "end_turn",
        "result": "done",
        "session_id": _scenario.get("session_id", SESSION_ID),
        "total_cost_usd": 0.001,
        "num_turns": 1,
        "duration_ms": 10,
        "usage": {"input_tokens": 10, "output_tokens": 5},
        "modelUsage": {},
        "terminal_reason": "completed",
    }
    message.update({k: v for k, v in step.items() if k != "op"})
    return message


def _assistant(
    content: list[dict[str, Any]],
    message_id: str = "msg_fake_1",
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "type": "assistant",
        "parent_tool_use_id": None,
        "session_id": _scenario.get("session_id", SESSION_ID),
        "message": {
            "id": message_id,
            "model": _scenario.get("model", MODEL),
            "role": "assistant",
            "content": content,
            "usage": usage if usage is not None else {"input_tokens": 10, "output_tokens": 5},
        },
    }


def _step_expect(step: dict[str, Any]) -> None:
    kind = step.get("type", "user")
    subtype = step.get("subtype")
    match = step.get("match", {})

    def predicate(item: dict[str, Any]) -> bool:
        if item.get("type") != kind:
            return False
        if kind == "control_request" and not _is_control(item, subtype):
            return False
        return _subset(match, item)

    item = _take(predicate, f"{kind}/{subtype or '*'} matching {match}")
    if kind == "control_request" and step.get("respond", {}) is not None:
        request_id = item["request_id"]
        if "error" in step:
            error = {"subtype": "error", "request_id": request_id, "error": step["error"]}
            _out({"type": "control_response", "response": error})
        else:
            _out(_success(request_id, step.get("respond", {})))


def _step_control(step: dict[str, Any]) -> None:
    expected: dict[str, Any] = {}
    for index, request in enumerate(step["requests"]):
        request_id = f"cli_{index}"
        body = {k: v for k, v in request.items() if k != "expect"}
        expected[request_id] = request.get("expect")
        _out({"type": "control_request", "request_id": request_id, "request": body})
    order: list[str] = []
    responses: dict[str, Any] = {}
    while len(order) < len(expected):
        item = _take(
            lambda m: (
                m.get("type") == "control_response"
                and m.get("response", {}).get("request_id") in expected
                and m["response"]["request_id"] not in responses
            ),
            "control_response",
        )
        response = item["response"]
        request_id = response["request_id"]
        want = expected[request_id]
        if want is not None and not _subset(want, response):
            _fail(f"control_response {request_id}: expected {want}, got {response}")
        order.append(request_id)
        responses[request_id] = response
    _out({"type": "system", "subtype": "fake_report", "order": order, "responses": responses})


def _step_reply_controls(step: dict[str, Any]) -> None:
    requests = [_take(_is_control, "control_request") for _ in range(int(step["count"]))]
    if step.get("reverse"):
        requests.reverse()
    for request in requests:
        body = request.get("request", {})
        reply = {"echo": body.get("subtype"), **step.get("respond", {})}
        _out(_success(request["request_id"], reply))


def _step_wait_interrupt(step: dict[str, Any]) -> None:
    request = _take(lambda m: _is_control(m, "interrupt"), "interrupt")
    _out(_success(request["request_id"], {"still_queued": []}))
    _out(
        {
            "type": "user",
            "parent_tool_use_id": None,
            "session_id": _scenario.get("session_id", SESSION_ID),
            "message": {
                "role": "user",
                "content": [{"type": "text", "text": "[Request interrupted by user]"}],
            },
        }
    )
    _out(_result({"stop_reason": None, "result": "", **step.get("result", {})}))


def _run_step(step: dict[str, Any]) -> None:  # noqa: PLR0912
    op = step["op"]
    if op == "expect":
        _step_expect(step)
    elif op == "init":
        _out(_init(step))
    elif op == "assistant":
        _out(_assistant(step["content"], step.get("id", "msg_fake_1"), step.get("usage")))
    elif op == "result":
        _out(_result(step))
    elif op == "emit":
        _out(step["message"])
    elif op == "raw":
        sys.stdout.write(step["text"] + "\n")
        sys.stdout.flush()
    elif op == "big":
        _out(_assistant([{"type": "text", "text": "x" * int(step["bytes"])}], "msg_big"))
    elif op == "control":
        _step_control(step)
    elif op == "reply_controls":
        _step_reply_controls(step)
    elif op == "wait_interrupt":
        _step_wait_interrupt(step)
    elif op == "sleep":
        time.sleep(float(step["seconds"]))
    elif op == "spawn_child":
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(300)"],
            stdin=subprocess.DEVNULL,
        )
        _out({"type": "system", "subtype": "fake_child", "pid": child.pid})
    elif op == "ignore_sigterm":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    elif op == "exit":
        sys.stderr.write(step.get("stderr", ""))
        sys.stderr.flush()
        sys.stdout.flush()
        os._exit(int(step.get("code", 1)))
    elif op == "hang":
        while True:
            time.sleep(3600)
    else:
        _fail(f"unknown scenario op {op!r}")


def _select_subscenario(scenario: dict[str, Any]) -> None:
    """Resolve ``by_prompt``, ``on_resume``, and ``invocations`` sub-scenarios."""
    by_prompt = scenario.pop("by_prompt", None)
    if by_prompt and "--system-prompt-file" in sys.argv[:-1]:
        # One scenario per agent: the first key found in this worker's system prompt.
        prompt_path = sys.argv[sys.argv.index("--system-prompt-file") + 1]
        prompt = Path(prompt_path).read_text(encoding="utf-8")
        chosen = next((sub for key, sub in by_prompt.items() if key in prompt), None)
        if chosen is None:
            _fail(f"no by_prompt scenario matches the system prompt {prompt[:80]!r}")
        scenario.update(chosen)

    is_resume = "--resume" in sys.argv[:-1]
    on_resume = scenario.pop("on_resume", None)
    if is_resume and isinstance(on_resume, dict):
        scenario.update(on_resume)

    invocations = scenario.pop("invocations", None)
    if isinstance(invocations, list) and invocations:
        counter_file = os.environ.get("FAKE_CLAUDE_COUNTER")
        index = 0
        if counter_file:
            cpath = Path(counter_file)
            cpath.parent.mkdir(parents=True, exist_ok=True)
            key = "default"
            if "--system-prompt-file" in sys.argv[:-1]:
                key = Path(sys.argv[sys.argv.index("--system-prompt-file") + 1]).parent.name
            counts: dict[str, int] = {}
            if cpath.exists():
                try:
                    counts = json.loads(cpath.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    counts = {}
            index = int(counts.get(key, 0))
            counts[key] = index + 1
            cpath.write_text(json.dumps(counts), encoding="utf-8")
        chosen = invocations[min(index, len(invocations) - 1)]
        if isinstance(chosen, dict):
            scenario.update(chosen)


def main() -> None:
    raw = os.environ.get("FAKE_CLAUDE_SCENARIO", "")
    if raw.lstrip().startswith("{"):
        _scenario.update(json.loads(raw))
    elif raw:
        _scenario.update(json.loads(Path(raw).read_text(encoding="utf-8")))
    _select_subscenario(_scenario)
    if "session_id" not in _scenario:
        if "--session-id" in sys.argv[:-1]:
            # Like the real CLI, a new session takes the id Strix asked for.
            _scenario["session_id"] = sys.argv[sys.argv.index("--session-id") + 1]
        elif "--resume" in sys.argv[:-1]:
            _scenario["session_id"] = sys.argv[sys.argv.index("--resume") + 1]
    keep = ("FAKE_", "CLAUDE_", "ENABLE_", "MCP_", "MAX_MCP_", "DISABLE_", "ANTHROPIC_")
    snapshot = {
        "argv": sys.argv[1:],
        "cwd": str(Path.cwd()),
        "pgid": os.getpgid(0),
        "env": {k: v for k, v in os.environ.items() if k.startswith(keep)},
    }
    record = os.environ.get("FAKE_CLAUDE_RECORD")
    if record:
        Path(record).write_text(json.dumps(snapshot), encoding="utf-8")
    records = os.environ.get("FAKE_CLAUDE_RECORDS")
    if records:
        with Path(records).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(snapshot) + "\n")
    for step in _scenario.get("steps", []):
        _run_step(step)
    while _read_line() is not None:
        pass


if __name__ == "__main__":
    main()
