"""One headless ``claude -p`` worker driven over stream-json (design §0.1, §3.1, §4.6-4.7).

:class:`ClaudeCodeProcess` owns the subprocess and the wire protocol, nothing else:

* spawn with the caller's argv/env/cwd in its own process group;
* a reader task that parses stdout into typed messages, answers the CLI's
  ``control_request`` lines through pluggable handlers (``mcp_message`` for the SDK MCP
  server, ``hook_callback`` for hooks), and correlates ``control_response`` lines with the
  requests Strix sent (``initialize``, ``interrupt``, ...);
* a stderr drain into a bounded tail for error messages;
* one writer lock so concurrent writers never interleave lines;
* shutdown escalation: close stdin, wait, SIGTERM the group, wait, SIGKILL the group.

Argv and environment are built elsewhere (``strix.config.claude_code``); the MCP bridge
plugs in through :data:`McpMessageHandler` without this module importing it.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import itertools
import logging
import os
import secrets
import signal
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Final, Self

from strix.llm.claude_code.errors import (
    ClaudeCodeControlError,
    ClaudeCodeError,
    ClaudeCodeProcessError,
    ClaudeCodeProtocolError,
    ClaudeCodeResumeUnavailableError,
    ClaudeCodeTimeoutError,
)
from strix.llm.claude_code.protocol import (
    ControlCancelRequest,
    ControlRequest,
    ControlResponse,
    JsonObject,
    ResultMessage,
    StreamMessage,
    SystemInit,
    UnknownMessage,
    as_object,
    control_error,
    control_request,
    control_success,
    encode,
    parse_line,
    user_message,
)


if TYPE_CHECKING:
    from types import TracebackType


logger = logging.getLogger(__name__)

McpMessageHandler = Callable[[str, JsonObject], Awaitable[JsonObject | None]]
"""``(server_name, json_rpc_message) -> json_rpc_reply``. ``None`` for notifications.

The reply is sent verbatim as ``{"mcp_response": reply}``."""

HookCallbackHandler = Callable[[str, JsonObject, str | None], Awaitable[JsonObject]]
"""``(callback_id, hook_input, tool_use_id) -> hook_output``, e.g. ``{"continue": False}``."""

ControlRequestHandler = Callable[[ControlRequest], Awaitable[JsonObject]]
"""Fallback for any other inbound subtype (``can_use_tool``, ...). Returns the response
body; raising sends an error response."""

DEFAULT_STREAM_LIMIT: Final = 64 * 1024 * 1024
DEFAULT_STDERR_TAIL: Final = 64 * 1024
DEFAULT_CONTROL_TIMEOUT: Final = 60.0

_EOF: Final = object()
_request_counter = itertools.count(1)

# pid -> process group of every live worker, for the atexit/signal backstop (design §7).
_LIVE_GROUPS: dict[int, int] = {}
_SIGNAL_INSTALLED = False


def kill_all_workers(sig: int = signal.SIGKILL) -> None:
    """Signal the process group of every live worker. Safe to call from a signal handler
    or ``atexit``; never raises."""
    for pgid in list(_LIVE_GROUPS.values()):
        with contextlib.suppress(OSError):
            os.killpg(pgid, sig)


def live_worker_pids() -> list[int]:
    return list(_LIVE_GROUPS)


def _install_signal_backstop() -> None:
    """Install a chain-safe SIGTERM backstop in the main thread so workers never orphan."""
    global _SIGNAL_INSTALLED  # noqa: PLW0603
    if _SIGNAL_INSTALLED or threading.current_thread() is not threading.main_thread():
        return
    _SIGNAL_INSTALLED = True
    try:
        previous = signal.getsignal(signal.SIGTERM)
    except (OSError, ValueError):
        return

    def _on_sigterm(signum: int, frame: Any) -> None:
        kill_all_workers(signal.SIGKILL)
        if callable(previous):
            previous(signum, frame)
        elif previous == signal.SIG_DFL:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

    with contextlib.suppress(OSError, ValueError):
        signal.signal(signal.SIGTERM, _on_sigterm)


atexit.register(kill_all_workers)


class ClaudeCodeProcess:
    """A single ``claude -p --input-format stream-json --output-format stream-json`` worker.

    Usage::

        proc = ClaudeCodeProcess(argv, env=env, cwd=cwd, mcp_handler=bridge.handle)
        await proc.start()
        fin = hook_matcher("mcp__strix__finish_scan", ["fin"])
        await proc.initialize(hooks={"PostToolUse": [fin]})
        await proc.send_user("...")
        async for message in proc.receive_turn():
            ...
        await proc.close()

    Handlers may be assigned after construction (``proc.mcp_handler = ...``); they run as
    separate tasks so a long tool call never blocks the reader.
    """

    def __init__(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        mcp_handler: McpMessageHandler | None = None,
        hook_handler: HookCallbackHandler | None = None,
        control_handler: ControlRequestHandler | None = None,
        expected_model: str | None = None,
        expected_session_id: str | None = None,
        stream_limit: int = DEFAULT_STREAM_LIMIT,
        stderr_tail_bytes: int = DEFAULT_STDERR_TAIL,
        control_timeout: float | None = DEFAULT_CONTROL_TIMEOUT,
    ) -> None:
        if not argv:
            raise ValueError("argv must name the claude binary")
        self.argv: list[str] = list(argv)
        self.env: dict[str, str] | None = dict(env) if env is not None else None
        self.cwd = cwd
        self.mcp_handler = mcp_handler
        self.hook_handler = hook_handler
        self.control_handler = control_handler
        self.expected_model = expected_model
        self.expected_session_id = expected_session_id
        self.stream_limit = stream_limit
        self.control_timeout = control_timeout

        self._stderr_tail_bytes = stderr_tail_bytes
        self._stderr = bytearray()
        self._proc: asyncio.subprocess.Process | None = None
        self._pgid: int | None = None
        self._queue: asyncio.Queue[StreamMessage | object] = asyncio.Queue()
        self._terminal: ClaudeCodeError | None = None
        self._pending: dict[str, tuple[str, asyncio.Future[JsonObject]]] = {}
        self._inbound: dict[str, asyncio.Task[None]] = {}
        self._withdrawn: set[str] = set()
        self._write_lock = asyncio.Lock()
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._closing = False
        self.init: SystemInit | None = None

    # ------------------------------------------------------------------ state

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc else None

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode if self._proc else None

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    @property
    def session_id(self) -> str | None:
        return self.init.session_id if self.init else None

    @property
    def cli_version(self) -> str | None:
        return self.init.cli_version if self.init else None

    @property
    def stderr_tail(self) -> str:
        return self._stderr.decode("utf-8", "replace")

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        if self._proc is not None:
            raise RuntimeError("ClaudeCodeProcess already started")
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *self.argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self.env,
                cwd=self.cwd,
                limit=self.stream_limit,
                start_new_session=True,
            )
        except OSError as exc:
            raise ClaudeCodeProcessError(f"could not start {self.argv[0]!r}: {exc}") from exc
        self._pgid = self._proc.pid  # start_new_session: the worker leads its own group
        _LIVE_GROUPS[self._proc.pid] = self._pgid
        _install_signal_backstop()
        self._reader_task = asyncio.create_task(self._read_stdout(), name="claude-code-stdout")
        self._stderr_task = asyncio.create_task(self._read_stderr(), name="claude-code-stderr")

    async def close(
        self,
        *,
        interrupt: bool = False,
        grace: float = 3.0,
        term_grace: float = 2.0,
    ) -> int | None:
        """Shut the worker down and return its exit code.

        Optionally interrupt the running turn, then close stdin (the CLI exits once
        idle), wait ``grace`` seconds, SIGTERM the process group, wait ``term_grace``,
        then SIGKILL the group. Idempotent and cancel-safe (always reaps the group).
        """
        proc = self._proc
        if proc is None:
            return None
        self._closing = True
        try:
            if interrupt and proc.returncode is None and self._terminal is None:
                with contextlib.suppress(ClaudeCodeError):
                    await self.interrupt(timeout=grace)
            await self._close_stdin()
            if not await self._wait(proc, grace):
                self._signal_group(signal.SIGTERM)
                if not await self._wait(proc, term_grace):
                    self._signal_group(signal.SIGKILL)
                    await proc.wait()
        finally:
            # The leader is gone (or close was cancelled): kill any stragglers in its group.
            self._signal_group(signal.SIGKILL)
            _LIVE_GROUPS.pop(proc.pid, None)
            with contextlib.suppress(asyncio.CancelledError):
                await self._finish_tasks()
        return proc.returncode

    async def kill(self) -> int | None:
        """SIGKILL the process group immediately."""
        return await self.close(grace=0, term_grace=0)

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    # ------------------------------------------------------------------ outbound

    async def write(self, message: JsonObject) -> None:
        """Write one stream-json line. Serialised by the writer lock."""
        proc = self._require_proc()
        stdin = proc.stdin
        if stdin is None or stdin.is_closing():
            raise ClaudeCodeProcessError(
                "claude stdin is closed",
                returncode=proc.returncode,
                stderr_tail=self.stderr_tail,
            )
        async with self._write_lock:
            try:
                stdin.write(encode(message))
                await stdin.drain()
            except (BrokenPipeError, ConnectionResetError) as exc:
                raise ClaudeCodeProcessError(
                    f"claude stdin closed: {exc}",
                    returncode=proc.returncode,
                    stderr_tail=self.stderr_tail,
                ) from exc

    async def send_user(self, content: str | list[JsonObject]) -> None:
        """Start a turn (or queue one) with a ``user`` message."""
        await self.write(user_message(content))

    async def request(
        self,
        subtype: str,
        *,
        timeout: float | None = None,
        **fields: Any,
    ) -> JsonObject:
        """Send a ``control_request`` and wait for its ``control_response`` body.

        Raises :class:`ClaudeCodeControlError` on an error response,
        :class:`ClaudeCodeTimeoutError` after ``timeout`` (default ``control_timeout``),
        or the process's terminal error if it dies first.
        """
        self._require_proc()
        if self._terminal is not None:
            raise self._terminal
        request_id = f"strix_{next(_request_counter)}_{secrets.token_hex(4)}"
        future: asyncio.Future[JsonObject] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = (subtype, future)
        try:
            await self.write(control_request(request_id, subtype, **fields))
            limit = self.control_timeout if timeout is None else timeout
            try:
                return await asyncio.wait_for(asyncio.shield(future), limit)
            except TimeoutError as exc:
                raise ClaudeCodeTimeoutError(
                    f"no control_response to {subtype!r} within {limit}s"
                ) from exc
        finally:
            self._pending.pop(request_id, None)
            if not future.done():
                future.cancel()

    async def initialize(
        self,
        hooks: Mapping[str, Sequence[JsonObject]] | None = None,
        *,
        timeout: float | None = None,
        **fields: Any,
    ) -> JsonObject:
        """Send ``initialize`` (hook registrations and any extra fields).

        ``hooks`` maps an event (``PreToolUse``, ``PostToolUse``, ``PreCompact``, ...) to
        :func:`~strix.llm.claude_code.protocol.hook_matcher` entries. The response holds
        account and command metadata; do not log it verbatim.
        """
        payload_hooks = {k: list(v) for k, v in hooks.items()} if hooks else None
        return await self.request("initialize", timeout=timeout, hooks=payload_hooks, **fields)

    async def interrupt(self, *, timeout: float | None = None) -> JsonObject:
        """Interrupt the running turn. The CLI answers, then emits that turn's ``result``."""
        return await self.request("interrupt", timeout=timeout)

    def cancel_inbound(self) -> int:
        """Cancel every in-flight ``control_request`` handler (each gets an error reply).

        Returns the number cancelled. Used by an immediate ``stream.cancel()``.
        """
        tasks = [t for t in self._inbound.values() if not t.done()]
        for task in tasks:
            task.cancel()
        return len(tasks)

    # ------------------------------------------------------------------ inbound

    async def receive(self) -> StreamMessage:
        """Next non-control message.

        Raises :class:`ClaudeCodeProcessError` once stdout reaches EOF and every earlier
        message was consumed, or :class:`ClaudeCodeProtocolError` after a protocol
        violation.
        """
        self._require_proc()
        if self._queue.empty() and self._terminal is not None:
            raise self._terminal
        item = await self._queue.get()
        if item is _EOF:
            assert self._terminal is not None
            raise self._terminal
        return item  # type: ignore[return-value]

    async def receive_turn(self) -> AsyncIterator[StreamMessage]:
        """Yield messages up to and including the turn's :class:`ResultMessage`.

        EOF before the ``result`` raises :class:`ClaudeCodeProcessError`.
        """
        while True:
            message = await self.receive()
            yield message
            if isinstance(message, ResultMessage):
                return

    # ------------------------------------------------------------------ internals

    def _require_proc(self) -> asyncio.subprocess.Process:
        if self._proc is None:
            raise RuntimeError("ClaudeCodeProcess not started")
        return self._proc

    def _set_terminal(self, error: ClaudeCodeError) -> None:
        if self._terminal is not None:
            return
        self._terminal = error
        for _subtype, future in list(self._pending.values()):
            if not future.done():
                future.set_exception(error)
        self._queue.put_nowait(_EOF)

    async def _read_stdout(self) -> None:
        proc = self._require_proc()
        assert proc.stdout is not None
        try:
            while True:
                try:
                    line = await proc.stdout.readline()
                except (ValueError, asyncio.LimitOverrunError) as exc:
                    self._set_terminal(
                        ClaudeCodeProtocolError(
                            f"stream-json line exceeds {self.stream_limit} bytes: {exc}",
                            cli_version=self.cli_version,
                        )
                    )
                    return
                if not line:
                    break
                if not line.strip():
                    continue
                try:
                    message = parse_line(line)
                    self._dispatch(message)
                except ClaudeCodeProtocolError as exc:
                    if exc.cli_version is None and self.cli_version is not None:
                        exc = type(exc)(str(exc), cli_version=self.cli_version)
                    self._set_terminal(exc)
                    return
        except asyncio.CancelledError:
            self._set_terminal(ClaudeCodeProcessError("claude reader cancelled"))
            raise
        # EOF: let the exit code and stderr settle so the error says why.
        await self._wait(proc, 5.0)
        if self._stderr_task is not None:
            with contextlib.suppress(asyncio.TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(asyncio.shield(self._stderr_task), 1.0)
        reason = "claude closed stdout" if self._closing else "claude exited without a result"
        self._set_terminal(
            ClaudeCodeProcessError(reason, returncode=proc.returncode, stderr_tail=self.stderr_tail)
        )

    def _dispatch(self, message: Any) -> None:
        if isinstance(message, ControlRequest):
            rid = message.request_id
            task = asyncio.create_task(
                self._handle_inbound(message), name=f"claude-code-ctrl-{message.subtype}"
            )
            self._inbound[rid] = task

            def _forget(_task: asyncio.Task[None], rid: str = rid) -> None:
                if self._inbound.get(rid) is _task:
                    del self._inbound[rid]

            task.add_done_callback(_forget)
            return
        if isinstance(message, ControlResponse):
            entry = self._pending.get(message.request_id)
            if entry is None:
                logger.debug("control_response for unknown request %s", message.request_id)
                return
            subtype, future = entry
            if future.done():
                return
            if message.ok:
                future.set_result(message.response)
            else:
                future.set_exception(ClaudeCodeControlError(subtype, message.error or "error"))
            return
        if isinstance(message, ControlCancelRequest):
            pending_task = self._inbound.get(message.request_id)
            if pending_task is not None and not pending_task.done():
                self._withdrawn.add(message.request_id)
                pending_task.cancel()
            return
        if isinstance(message, SystemInit):
            self._check_init(message)
        elif isinstance(message, UnknownMessage):
            logger.debug("claude: unhandled message type %r", message.type)
        self._queue.put_nowait(message)

    def _check_init(self, init: SystemInit) -> None:
        if self.expected_session_id is not None and init.session_id != self.expected_session_id:
            raise ClaudeCodeResumeUnavailableError(
                f"claude started session {init.session_id!r}, "
                f"expected {self.expected_session_id!r}",
                cli_version=init.cli_version,
            )
        if self.expected_model is not None and init.model != self.expected_model:
            raise ClaudeCodeProtocolError(
                f"claude runs model {init.model!r}, expected {self.expected_model!r}",
                cli_version=init.cli_version,
            )
        self.init = init

    async def _handle_inbound(self, request: ControlRequest) -> None:
        rid = request.request_id
        try:
            response = await self._answer(request)
        except asyncio.CancelledError:
            if rid in self._withdrawn:
                self._withdrawn.discard(rid)
            else:
                await self._reply(control_error(rid, "cancelled by Strix"))
            raise
        except Exception as exc:
            logger.exception("claude control_request %s handler failed", request.subtype)
            await self._reply(control_error(rid, f"{type(exc).__name__}: {exc}"))
            return
        await self._reply(control_success(rid, response))

    async def _answer(self, request: ControlRequest) -> JsonObject:
        body = request.request
        if request.subtype == "mcp_message":
            if self.mcp_handler is None:
                raise ClaudeCodeError("no MCP handler is attached")
            server = body.get("server_name")
            message = as_object(body.get("message"))
            if not isinstance(server, str) or message is None:
                raise ClaudeCodeError("mcp_message without server_name or message")
            return {"mcp_response": await self.mcp_handler(server, message)}
        if request.subtype == "hook_callback":
            if self.hook_handler is None:
                raise ClaudeCodeError("no hook handler is attached")
            callback_id = body.get("callback_id")
            hook_input = body.get("input")
            tool_use_id = body.get("tool_use_id")
            if not isinstance(callback_id, str):
                raise ClaudeCodeError("hook_callback without callback_id")
            return await self.hook_handler(
                callback_id,
                as_object(hook_input) or {},
                tool_use_id if isinstance(tool_use_id, str) else None,
            )
        if self.control_handler is not None:
            return await self.control_handler(request)
        raise ClaudeCodeError(f"unsupported control request {request.subtype!r}")

    async def _reply(self, message: JsonObject) -> None:
        try:
            await self.write(message)
        except ClaudeCodeError as exc:
            logger.debug("could not answer claude control_request: %s", exc)

    async def _read_stderr(self) -> None:
        proc = self._require_proc()
        assert proc.stderr is not None
        while chunk := await proc.stderr.read(65536):
            self._stderr += chunk
            overflow = len(self._stderr) - self._stderr_tail_bytes
            if overflow > 0:
                del self._stderr[:overflow]

    async def _close_stdin(self) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return
        async with self._write_lock:
            if not proc.stdin.is_closing():
                proc.stdin.close()
            with contextlib.suppress(OSError):
                await proc.stdin.wait_closed()

    @staticmethod
    async def _wait(proc: asyncio.subprocess.Process, timeout: float) -> bool:
        if proc.returncode is not None:
            return True
        if timeout <= 0:
            return False
        try:
            await asyncio.wait_for(proc.wait(), timeout)
        except TimeoutError:
            return False
        return True

    def _signal_group(self, sig: int) -> None:
        if self._pgid is None:
            return
        with contextlib.suppress(OSError):
            os.killpg(self._pgid, sig)

    async def _finish_tasks(self) -> None:
        for task in list(self._inbound.values()):
            task.cancel()
        tasks = [t for t in (self._reader_task, self._stderr_task) if t is not None]
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(
                asyncio.gather(*tasks, *self._inbound.values(), return_exceptions=True), 5.0
            )
        for task in tasks:
            if not task.done():
                task.cancel()
        if self._terminal is None:
            self._set_terminal(
                ClaudeCodeProcessError(
                    "claude closed stdout",
                    returncode=self.returncode,
                    stderr_tail=self.stderr_tail,
                )
            )


__all__ = [
    "DEFAULT_CONTROL_TIMEOUT",
    "DEFAULT_STDERR_TAIL",
    "DEFAULT_STREAM_LIMIT",
    "ClaudeCodeProcess",
    "ControlRequestHandler",
    "HookCallbackHandler",
    "McpMessageHandler",
    "kill_all_workers",
    "live_worker_pids",
]
