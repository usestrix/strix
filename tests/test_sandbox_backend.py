"""How the host asks the sandbox about its traffic, and what it does with odd answers."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest

from strix.runtime.docker_client import ProgramChannel, StrixDockerSandboxSession
from strix.runtime.session_manager import _channels
from strix.tools.proxy import sandbox_backend
from strix.tools.proxy.backend import ProxyError, Target
from strix.tools.proxy.sandbox_backend import SandboxBackend


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


DONE = {"result": None}
OUTCOME = {
    "ok": True,
    "request_id": "2",
    "error": None,
    "elapsed_ms": 1,
    "response_raw": "b2s=",
    "note": None,
}


class _Channel:
    """A process that answers with what ``answer`` gives for the method."""

    def __init__(self, sandbox: _Sandbox) -> None:
        self._sandbox = sandbox
        self._out: list[bytes | Exception] = []
        self.errors = b""
        self.gone = self.closed = False

    def send(self, data: bytes, _seconds: float) -> None:
        if self.gone:
            raise BrokenPipeError
        assert data.count(b"\n") == 1
        call = json.loads(data)
        self._sandbox.asked.append((call["method"], call["arguments"], call["seconds"]))
        answer = self._sandbox.answer(call["method"])
        if isinstance(answer, dict) and answer:
            answer = {"id": call["id"], **answer}
        if isinstance(answer, dict | list) or answer is None:
            answer = json.dumps(answer).encode()
        if isinstance(answer, bytes):
            half = len(answer) // 2
            self._out = [b"\n", answer[:half], answer[half:] + b"\n"]
        elif isinstance(answer, SimpleNamespace):  # it ends without an answer
            self.errors = answer.errors
            self._out = [b"\n", b""] if answer.begun else [b""]
        else:
            self._out = [b"\n", answer]

    def receive(self, seconds: float) -> bytes:
        assert seconds > 0
        piece = self._out.pop(0)
        if isinstance(piece, Exception):
            raise piece
        return piece

    def close(self) -> None:
        self.closed = True


class _Sandbox:
    def __init__(self, answer: Callable[[str], Any]) -> None:
        self.answer = answer
        self.asked: list[tuple[str, dict[str, Any], float]] = []
        self.channels: list[_Channel] = []

    async def open_channel(self, *command: str) -> _Channel:
        assert command == ("/usr/bin/python3", "/opt/strix-python/proxy_api.py", "serve")
        self.channels.append(_Channel(self))
        return self.channels[-1]

    @property
    def workers(self) -> list[_Channel]:
        """Without the process that waited for the proxy. That one is not used again, since on
        Linux it can have a user number that may not read the history."""
        assert self.channels[0].closed
        return self.channels[1:]


def _backend(answer: Any) -> tuple[SandboxBackend, _Sandbox]:
    sandbox = _Sandbox(answer if callable(answer) else lambda _method: answer)
    return SandboxBackend(sandbox.open_channel), sandbox


def _ends(errors: bytes = b"", *, begun: bool = True) -> SimpleNamespace:
    return SimpleNamespace(errors=errors, begun=begun)


async def test_the_first_calls_wait_for_the_proxy_once() -> None:
    backend, sandbox = _backend({"result": []})
    await asyncio.gather(*(backend.list_scopes() for _ in range(5)))
    assert [method for method, *_ in sandbox.asked] == ["wait", *["list_scopes"] * 5]


async def test_a_proxy_that_did_not_start_is_asked_again_next_time() -> None:
    answers = iter([{"error": "The proxy in the sandbox did not start"}, DONE, {"result": []}])
    backend, sandbox = _backend(lambda _method: next(answers))
    with pytest.raises(ProxyError, match="did not start"):
        await backend.list_scopes()
    assert await backend.list_scopes() == []
    assert [method for method, *_ in sandbox.asked] == ["wait", "wait", "list_scopes"]


async def test_one_process_answers_call_after_call() -> None:
    backend, sandbox = _backend({"result": []})
    for _ in range(5):
        await backend.list_scopes()
    assert len(sandbox.workers) == 1


async def test_a_call_does_not_wait_for_another() -> None:
    held, begun = threading.Event(), threading.Event()

    def answer(method: str) -> Any:
        if method == "existing_ids":
            begun.set()
            assert held.wait(10)
        return {"result": []}

    backend, sandbox = _backend(answer)
    slow = asyncio.create_task(backend.existing_ids(["1"]))
    await asyncio.to_thread(begun.wait, 10)
    assert await asyncio.wait_for(backend.list_scopes(), 5) == []
    held.set()
    assert await slow == set()
    assert len(sandbox.workers) == 2


async def test_a_call_nobody_waits_for_keeps_its_process_to_itself() -> None:
    """Else the next call would read the answer of the cancelled one."""
    held, begun = threading.Event(), threading.Event()

    def answer(method: str) -> Any:
        if method == "existing_ids":
            begun.set()
            assert held.wait(10)
            return {"result": ["1"]}
        return {"result": []}

    backend, sandbox = _backend(answer)
    slow = asyncio.create_task(backend.existing_ids(["1"]))
    await asyncio.to_thread(begun.wait, 10)
    slow.cancel()
    with pytest.raises(asyncio.CancelledError):
        await slow
    assert await backend.list_scopes() == []
    assert len(sandbox.workers) == 2
    held.set()


async def test_only_some_processes_are_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox_backend, "_MAX_IDLE", 2)
    together = threading.Barrier(5)

    def answer(method: str) -> Any:
        if method != "wait":
            together.wait(10)
        return {"result": []}

    backend, sandbox = _backend(answer)
    await asyncio.gather(*(backend.list_scopes() for _ in range(5)))
    assert len(sandbox.workers) == 5
    assert sum(channel.closed for channel in sandbox.workers) == 3
    backend.close()
    assert all(channel.closed for channel in sandbox.workers)


@pytest.mark.parametrize("how", ["before", "while sending"])
async def test_an_idle_process_that_was_ended_is_replaced(how: str) -> None:
    answers: list[Any] = [DONE, {"result": []}]
    if how == "while sending":
        answers.append(_ends(begun=False))
    given = iter(answers)
    backend, sandbox = _backend(lambda _method: next(given, {"result": OUTCOME}))
    await backend.list_scopes()
    if how == "before":
        sandbox.workers[0].gone = True
    done = await backend.replay(b"GET /", Target("t", 80, is_tls=False))
    assert done.request_id == "2"
    assert len(sandbox.workers) == 2
    assert sandbox.workers[0].closed


async def test_a_request_that_may_have_been_sent_is_not_sent_again() -> None:
    backend, sandbox = _backend(lambda method: DONE if method == "wait" else _ends(b"Killed"))
    with pytest.raises(ProxyError, match="failed at replay: Killed"):
        await backend.replay(b"GET /", Target("t", 80, is_tls=False))
    assert [method for method, *_ in sandbox.asked] == ["wait", "replay"]


async def test_a_program_that_cannot_start_is_not_tried_forever() -> None:
    backend, sandbox = _backend(_ends(b"python3: can't open file\n", begun=False))
    with pytest.raises(ProxyError, match="failed at wait: python3: can't open file"):
        await backend.list_scopes()
    assert len(sandbox.channels) == 1


async def test_what_takes_too_long_says_what_to_do() -> None:
    backend, sandbox = _backend(lambda method: DONE if method == "wait" else TimeoutError())
    with pytest.raises(ProxyError, match=r"Narrow it with host="):
        await backend.list_requests(filter_="request:x")
    with pytest.raises(ProxyError, match="may have reached the target"):
        await backend.replay(b"", Target("t", 80, is_tls=False))
    assert all(channel.closed for channel in sandbox.channels)
    # The process ends itself when its time is over.
    backend, _ = _backend(lambda method: DONE if method == "wait" else _ends())
    with pytest.raises(ProxyError, match="longer than"):
        await backend._call("list_scopes", seconds=0)
    backend, _ = _backend(TimeoutError())
    with pytest.raises(ProxyError, match="did not start"):
        await backend.list_requests()


async def test_a_crash_in_the_sandbox_shows_its_last_line() -> None:
    crash = _ends(b"Traceback\n  File x\nsqlite3.DatabaseError: malformed\n")
    backend, _ = _backend(lambda method: DONE if method == "wait" else crash)
    with pytest.raises(ProxyError, match=r"failed at get_exchange: sqlite3\.DatabaseError"):
        await backend.get_exchange("1")


async def test_other_problems_come_through() -> None:
    async def fails(*_command: str) -> Any:
        raise RuntimeError("the container is gone")

    with pytest.raises(RuntimeError, match="container is gone"):
        await SandboxBackend(fails).existing_ids(["1"])


@pytest.mark.parametrize("answer", [{}, [], "text", 5, [[[]]]])
async def test_an_answer_of_the_wrong_shape_is_an_error(answer: Any) -> None:
    """The sandbox may be taken over by a target, so its answers are not trusted."""
    said = json.dumps(answer).encode()
    backend, _ = _backend(lambda method: DONE if method == "wait" else said)
    with pytest.raises(ProxyError):
        await backend.list_requests()


async def test_an_endless_answer_is_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox_backend, "_MAX_ANSWER", 1000)
    backend, sandbox = _backend(lambda method: DONE if method == "wait" else b"x" * 5000)
    with pytest.raises(ProxyError, match="too large"):
        await backend.list_scopes()
    assert sandbox.channels[0].closed


async def test_an_answer_to_another_call_is_not_taken() -> None:
    """A program that writes too much would shift every later answer by one."""
    backend, sandbox = _backend(
        lambda method: DONE if method == "wait" else {"id": 1, "result": ["7"]}
    )
    with pytest.raises(ProxyError, match="not its answer"):
        await backend.existing_ids(["1"])
    assert sandbox.channels[0].closed


async def test_a_connection_that_knows_no_timeout_does_not_hold_the_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox_backend, "_GRACE_SECONDS", 0.05)
    held = threading.Event()

    class Deaf(_Channel):
        def receive(self, _seconds: float) -> bytes:
            held.wait(10)
            return b""

    deaf = Deaf(_Sandbox(lambda _method: DONE))

    async def opened(*_command: str) -> Any:
        return deaf

    with pytest.raises(ProxyError, match="longer than 0 seconds"):
        await SandboxBackend(opened)._run("list_scopes", {}, 0)
    assert deaf.closed
    held.set()


# --- the stream to a container ---


@pytest.fixture
def pair() -> Iterator[tuple[ProgramChannel, socket.socket]]:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        yield ProgramChannel(SimpleNamespace(raw_sock=ours, close=ours.close)), theirs


def _frame(kind: int, data: bytes) -> bytes:
    return bytes([kind, 0, 0, 0]) + len(data).to_bytes(4) + data


def test_output_and_errors_are_kept_apart(pair: tuple[ProgramChannel, socket.socket]) -> None:
    channel, program = pair
    stream = _frame(1, b"one") + _frame(2, b"oh ") + _frame(1, b"") + _frame(2, b"no") + b""
    stream += _frame(1, b"two")
    for byte in stream:  # however the network cuts it
        program.sendall(bytes([byte]))
    program.shutdown(socket.SHUT_WR)
    received = b""
    while piece := channel.receive(5):
        received += piece
    assert received == b"onetwo"
    assert channel.errors == b"oh no"


def test_silence_is_a_timeout(pair: tuple[ProgramChannel, socket.socket]) -> None:
    channel, program = pair
    with pytest.raises(TimeoutError):
        channel.receive(0.01)
    channel.send(b"ask", 5)
    assert program.recv(10) == b"ask"
    channel.close()
    channel.close()


@pytest.mark.parametrize("kind", [1, 2], ids=["output", "errors"])
def test_a_trickle_does_not_extend_the_time(
    pair: tuple[ProgramChannel, socket.socket], kind: int
) -> None:
    channel, program = pair
    stop = threading.Event()

    def trickle() -> None:
        while not stop.wait(0.05):
            program.sendall(_frame(kind, b"."))

    writer = threading.Thread(target=trickle)
    writer.start()
    call = {"id": 1, "method": "list_scopes", "arguments": {}, "seconds": 0.3}
    started = time.monotonic()
    try:
        with (
            pytest.MonkeyPatch.context() as patch,
            pytest.raises(ProxyError, match="took longer than"),
        ):
            patch.setattr(sandbox_backend, "_GRACE_SECONDS", 0)
            sandbox_backend._exchange(channel, call)
    finally:
        stop.set()
        writer.join()
    assert time.monotonic() - started < 3


def test_a_named_pipe_of_windows() -> None:
    class NpipeSocket:
        """Its recv blocks without end, and its errors are no OSError."""

        data = _frame(1, b"hi")

        def settimeout(self, seconds: float) -> None:
            assert seconds > 0

        def recv(self, _count: int) -> bytes:
            raise AssertionError

        def recv_into(self, buffer: bytearray) -> int:
            if not self.data:
                raise RuntimeError("the pipe has been ended")
            piece, self.data = self.data[: len(buffer)], self.data[len(buffer) :]
            buffer[: len(piece)] = piece
            return len(piece)

    channel = ProgramChannel(SimpleNamespace(raw_sock=NpipeSocket()))
    assert channel.receive(5) == b"hi"
    with pytest.raises(ConnectionError, match="has been ended"):
        channel.receive(5)


async def test_a_program_is_started_in_the_container_behind_every_wrapper() -> None:
    ours, theirs = socket.socketpair()
    started: list[Any] = []

    def create(*arguments: Any, **options: Any) -> dict[str, str]:
        started.append((arguments, options))
        return {"Id": "e1"}

    api = SimpleNamespace(exec_create=create, exec_start=lambda *_a, **_o: ours)
    session = object.__new__(StrixDockerSandboxSession)
    session._container = cast("Any", SimpleNamespace(id="c1", client=SimpleNamespace(api=api)))
    wrapped = SimpleNamespace(_inner=SimpleNamespace(_inner=session))
    with ours, theirs:
        channel = await _channels(cast("Any", wrapped))("program", "serve")
        theirs.sendall(_frame(1, b"hello"))
        assert channel.receive(5) == b"hello"
    assert started == [(("c1", ["program", "serve"]), {"stdin": True})]
