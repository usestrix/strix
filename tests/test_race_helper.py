"""The sandbox race helper: request handling, both sync modes, and what it prints."""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from strix.core import race_helper
from strix.core.race import RACE_HELPER_SANDBOX_PATH, race_sandbox_files


if TYPE_CHECKING:
    from collections.abc import Iterator


class _Coupon:
    """A one-time coupon with a check-then-act gap, like a typical race bug."""

    def __init__(self) -> None:
        self.redeemed = 0
        self.seen_headers: list[str] = []


def _handler(coupon: _Coupon) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            coupon.seen_headers.append(self.headers.get("X-Copy", ""))
            if coupon.redeemed == 0:  # check ...
                time.sleep(0.2)
                coupon.redeemed += 1  # ... then act
                body = b"redeemed"
                status = 200
            else:
                body = b"already used"
                status = 409
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    return Handler


@pytest.fixture
def coupon_server() -> Iterator[tuple[str, _Coupon]]:
    coupon = _Coupon()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(coupon))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", coupon
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def run_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    log_dir = tmp_path / "runs"
    monkeypatch.setattr(race_helper, "RUN_LOG_DIR", str(log_dir))
    return log_dir


def test_sandbox_file_is_the_helper_source() -> None:
    [entry] = race_sandbox_files()
    assert entry["workspace_path"] == RACE_HELPER_SANDBOX_PATH
    source = entry["content"].decode()
    assert source == Path(race_helper.__file__).read_text(encoding="utf-8")
    # Standalone in the sandbox: nothing from the strix package.
    assert "from strix" not in source
    assert "import strix" not in source


def test_parse_raw_request_and_index_substitution() -> None:
    raw = (
        "POST /api/redeem?try={{n}} HTTP/1.1\r\nHost: shop.test\r\n"
        "Content-Type: application/json\r\nContent-Length: 999\r\nX-Copy: {{n}}\r\n\r\n"
        '{"code": "WELCOME", "nonce": {{n}}}'
    )
    request = race_helper.for_index(race_helper.parse_raw_request(raw), 12)
    assert request.method == "POST"
    assert request.path == "/api/redeem?try=12"
    assert request.body == b'{"code": "WELCOME", "nonce": 12}'
    headers = dict(request.headers)
    assert headers["X-Copy"] == "12"
    assert headers["Content-Length"] == str(len(request.body))
    assert list(dict(request.headers)).count("Content-Length") == 1


def test_command_line_headers_replace_file_headers() -> None:
    template = race_helper.parse_raw_request(
        "GET / HTTP/1.1\nHost: a.test\nCookie: old=1\nAccept: */*\n\n"
    )
    merged = race_helper.with_overrides(template, [("cookie", "session=new")])
    assert ("Cookie", "old=1") not in merged.headers
    assert ("cookie", "session=new") in merged.headers
    assert ("Accept", "*/*") in merged.headers


def test_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="request line"):
        race_helper.parse_raw_request("nonsense\n\n")
    with pytest.raises(ValueError, match="http"):
        race_helper.parse_target("ftp://host")
    assert race_helper.main(["--url", "http://127.0.0.1:9", "-n", "31", "--mode", "h1"]) == 2
    assert race_helper.main(["--url", "http://127.0.0.1:9", "-n", "1", "--mode", "h1"]) == 2


def test_h1_last_byte_sync_hits_a_check_then_act_gap(
    coupon_server: tuple[str, _Coupon], capsys: pytest.CaptureFixture[str], run_log: Path
) -> None:
    url, coupon = coupon_server
    code = race_helper.main(
        [
            "--url",
            url,
            "--method",
            "POST",
            "--path",
            "/redeem",
            "-H",
            "X-Copy: {{n}}",
            "-H",
            "X-Api-Key: do-not-print-me",
            "--data",
            '{"code": "WELCOME"}',
            "-n",
            "8",
            "--mode",
            "h1",
            "--json",
        ]
    )
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["mode"] == "h1"
    assert summary["sent"] == 8
    assert sorted(coupon.seen_headers) == sorted(str(i) for i in range(8))
    # The coupon was redeemed more than once: the requests overlapped.
    assert coupon.redeemed > 1
    assert sum(1 for r in summary["results"] if r["status"] == 200) == coupon.redeemed
    # The run log keeps results, never request content.
    [log] = list(run_log.iterdir())
    logged = log.read_text()
    assert '"sent": 8' in logged
    assert "do-not-print-me" not in logged
    assert "WELCOME" not in logged


def test_output_never_echoes_request_content(
    coupon_server: tuple[str, _Coupon], capsys: pytest.CaptureFixture[str]
) -> None:
    url, _ = coupon_server
    race_helper.main(
        [
            "--url",
            url,
            "--method",
            "POST",
            "--path",
            "/redeem",
            "--cookie",
            "session=secret-cookie-value",
            "--data",
            "token=secret-body",
            "-n",
            "3",
            "--mode",
            "h1",
        ]
    )
    out = capsys.readouterr().out
    assert "3 requests released together" in out
    assert "secret-cookie-value" not in out
    assert "secret-body" not in out
    assert "not proof" in out


def test_several_request_files_are_used_in_turn(
    coupon_server: tuple[str, _Coupon], tmp_path: Path
) -> None:
    url, coupon = coupon_server
    alice = tmp_path / "alice.txt"
    bob = tmp_path / "bob.txt"
    alice.write_text("POST /redeem HTTP/1.1\nX-Copy: alice-{{n}}\n\nx")
    bob.write_text("POST /redeem HTTP/1.1\nX-Copy: bob-{{n}}\n\nx")
    code = race_helper.main(
        ["--url", url, "--request", str(alice), "--request", str(bob), "-n", "4", "--mode", "h1"]
    )
    assert code == 0
    assert sorted(coupon.seen_headers) == ["alice-0", "alice-2", "bob-1", "bob-3"]


def test_reexec_only_when_needed(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, ...]] = []

    def fake_execve(*call: object) -> None:
        calls.append(call)

    monkeypatch.setattr(race_helper.os, "execve", fake_execve)
    monkeypatch.setattr(race_helper, "SYSTEM_PYTHON", sys.executable)
    monkeypatch.setattr(race_helper, "have_h2", lambda: False)
    monkeypatch.delenv(race_helper.REEXEC_MARKER, raising=False)

    race_helper.maybe_reexec("h1")
    assert calls == []

    monkeypatch.setenv("PYTHONPATH", "/app/.venv/lib")
    race_helper.maybe_reexec("auto")
    [(binary, raw_argv, raw_env)] = calls
    argv = cast("list[str]", raw_argv)
    env = cast("dict[str, str]", raw_env)
    assert binary == race_helper.SYSTEM_PYTHON
    assert argv[:2] == [race_helper.SYSTEM_PYTHON, "-I"]
    assert env[race_helper.REEXEC_MARKER] == "1"
    assert "PYTHONPATH" not in env

    calls.clear()
    monkeypatch.setenv(race_helper.REEXEC_MARKER, "1")
    race_helper.maybe_reexec("auto")
    assert calls == []


def _h2_server(stream_count: int) -> tuple[int, dict[str, Any], threading.Thread]:
    """A cleartext HTTP/2 server that records which read carried each stream's end."""
    h2_config = pytest.importorskip("h2.config")
    h2_connection = pytest.importorskip("h2.connection")
    h2_events = pytest.importorskip("h2.events")

    listener = socket.create_server(("127.0.0.1", 0))
    seen: dict[str, Any] = {"ended_in_read": {}, "paths": []}

    def serve() -> None:
        sock, _ = listener.accept()
        listener.close()
        conn = h2_connection.H2Connection(h2_config.H2Configuration(client_side=False))
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        reads = 0
        done = 0
        with sock:
            while done < stream_count:
                data = sock.recv(65_536)
                if not data:
                    return
                reads += 1
                for event in conn.receive_data(data):
                    if isinstance(event, h2_events.RequestReceived):
                        seen["paths"].append(dict(event.headers)[b":path"].decode())
                    elif isinstance(event, h2_events.StreamEnded):
                        seen["ended_in_read"][event.stream_id] = reads
                        body = f"stream {event.stream_id % 3}".encode()
                        conn.send_headers(
                            event.stream_id,
                            [(":status", "200"), ("content-length", str(len(body)))],
                        )
                        conn.send_data(event.stream_id, body, end_stream=True)
                        done += 1
                sock.sendall(conn.data_to_send())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return listener.getsockname()[1], seen, thread


def test_h2_single_packet_releases_every_stream_in_one_read(
    capsys: pytest.CaptureFixture[str],
) -> None:
    port, seen, thread = _h2_server(6)
    code = race_helper.main(
        [
            "--url",
            f"http://127.0.0.1:{port}",
            "--method",
            "POST",
            "--path",
            "/buy/{{n}}",
            "--data",
            "qty=1",
            "-n",
            "6",
            "--mode",
            "h2",
            "--json",
        ]
    )
    thread.join(timeout=5)
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["mode"] == "h2"
    assert [r["status"] for r in summary["results"]] == [200] * 6
    assert summary["distinct_responses"] == 3
    assert sorted(seen["paths"]) == sorted(f"/buy/{i}" for i in range(6))
    # Every stream ended in the same read: the final frames went out together.
    assert len(set(seen["ended_in_read"].values())) == 1


def test_h2_bodyless_requests_end_in_the_final_batch(
    capsys: pytest.CaptureFixture[str],
) -> None:
    port, seen, thread = _h2_server(4)
    code = race_helper.main(
        ["--url", f"http://127.0.0.1:{port}", "--path", "/claim", "-n", "4", "--mode", "h2"]
    )
    thread.join(timeout=5)
    assert code == 0
    assert "mode h2: 4 requests" in capsys.readouterr().out
    assert len(set(seen["ended_in_read"].values())) == 1


def test_auto_mode_uses_h1_for_cleartext_http(
    coupon_server: tuple[str, _Coupon], capsys: pytest.CaptureFixture[str]
) -> None:
    url, _ = coupon_server
    code = race_helper.main(["--url", url, "--method", "POST", "--path", "/redeem", "-n", "2"])
    assert code == 0
    assert capsys.readouterr().out.startswith("mode h1:")


def test_h2_mode_against_an_http1_server_fails_cleanly(
    coupon_server: tuple[str, _Coupon], capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("h2")
    url, _ = coupon_server
    code = race_helper.main(["--url", url, "--path", "/", "-n", "2", "--mode", "h2"])
    assert code == 2
    assert "did not agree to HTTP/2" in capsys.readouterr().out


def test_a_broken_h1_response_is_reported_not_raised(
    capsys: pytest.CaptureFixture[str],
) -> None:
    listener = socket.create_server(("127.0.0.1", 0))

    def answer(conn: socket.socket) -> None:
        with conn:
            data = b""
            while not data.endswith(b"\r\n\r\n"):
                data += conn.recv(4096)
            conn.sendall(b"NOT-HTTP garbage\r\n\r\n")

    def serve() -> None:
        workers = []
        for _ in range(2):
            conn, _ = listener.accept()
            workers.append(threading.Thread(target=answer, args=(conn,), daemon=True))
            workers[-1].start()
        for worker in workers:
            worker.join()
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    port = listener.getsockname()[1]
    code = race_helper.main(
        ["--url", f"http://127.0.0.1:{port}", "-n", "2", "--mode", "h1", "--json"]
    )
    thread.join(timeout=5)
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert [r.get("error") for r in summary["results"]] == ["BadStatusLine"] * 2


def test_h2_package_is_available_for_these_tests() -> None:
    # The h2 tests skip without it; keep that from passing silently.
    assert race_helper.have_h2()
