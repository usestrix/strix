"""Recorded requests are changed only where it was asked for."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

import pytest

from strix.core import secrets_vault
from strix.core.secrets_vault import SecretVault
from strix.tools.proxy.backend import ProxyError, RequestInfo, Target
from strix.tools.proxy.message import (
    address,
    built,
    modified,
    parse_request,
    parse_response,
    printable,
    response_summary,
)


_INFO = RequestInfo(
    "7", "shop.test", 443, "POST", "/api/orders", "id=1", is_tls=True, created_at=datetime.now(UTC)
)
_RAW = (
    b"POST /api/orders?id=1 HTTP/1.1\r\nhOsT: shop.test\r\nCookie: sid=1; lang=en\r\n"
    b"X-Two:a\r\nX-Two:  b \r\nContent-Length: 3\r\n\r\na=1"
)


def _sent(raw: bytes = _RAW, info: RequestInfo = _INFO, **changes: Any) -> bytes:
    return modified(info, raw, changes).request.encode()


@pytest.mark.parametrize(
    "raw",
    [
        _RAW,
        b"GET / HTTP/1.1\nHost: t\n\n",
        b"GET /a b HTTP/1.1\r\nHost: t\r\nno colon\r\n folded\r\n: empty\r\n\r\n",
        b"GET /\xff\x00 HTTP/1.1\r\nX: \xe4\r\n\r\n\x00\xff\r\n\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"GET /old\r\n\r\n",
        b"GET /a/../b/%2e%2e;x//?a&&b=%zz#c HTTP/1.1\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nG",
    ],
)
def test_without_a_change_every_byte_stays(raw: bytes) -> None:
    assert _sent(raw) == raw
    assert modified(_INFO, raw, {}).filled(*_parts(raw)).request.encode() == raw


def _parts(raw: bytes) -> tuple[str, dict[str, str], str]:
    draft = modified(_INFO, raw, {})
    return draft.url, draft.request.headers, draft.request.body


def test_only_what_was_asked_for_changes() -> None:
    assert _sent(cookies={"sid": "2", "new": "3"}, params={"id": "2"}, body="a=10") == (
        b"POST /api/orders?id=2 HTTP/1.1\r\nhOsT: shop.test\r\n"
        b"Cookie: sid=2; lang=en; new=3\r\nX-Two:a\r\nX-Two:  b \r\nContent-Length: 4\r\n\r\na=10"
    )


def test_a_header_replaces_all_of_its_name_in_place() -> None:
    changed = _sent(headers={"x-two": "c", "X-New": "d"})
    assert b"en\r\nx-two: c\r\nContent-Length: 3\r\nX-New: d\r\n\r\na=1" in changed


@pytest.mark.parametrize(
    ("headers", "framing"),
    [
        ({}, b"Content-Length: 5\r\n"),
        ({"Content-Length": "99"}, b"Content-Length: 99\r\n"),
        ({"Transfer-Encoding": "chunked"}, b"Transfer-Encoding: chunked\r\n"),
        (
            {"Content-Length": "4", "Transfer-Encoding": "chunked"},
            b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
        ),
    ],
)
def test_a_new_body_gets_a_length_unless_the_framing_is_the_test(
    headers: dict[str, str], framing: bytes
) -> None:
    head, _, body = _sent(body="b=100", headers=headers).partition(b"\r\n\r\n")
    assert body == b"b=100"
    assert (head + b"\r\n").endswith(framing)
    assert head.lower().count(b"content-length") == framing.lower().count(b"content-length")


def test_a_new_body_replaces_the_framing_of_chunks() -> None:
    raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    assert parse_request(raw).content == "abc"
    assert _sent(raw, body="xy") == b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nxy"
    assert _sent(raw, body="") == b"POST / HTTP/1.1\r\n\r\n"


def test_the_length_counts_bytes() -> None:
    assert b"Content-Length: 4\r\n" in _sent(body="üü")


@pytest.mark.parametrize(
    ("url", "target", "host"),
    [
        (
            "http://other.test:8080/x",
            Target("other.test", 8080, is_tls=False),
            b"Host: other.test:8080",
        ),
        ("https://[::1]:8443/x", Target("::1", 8443, is_tls=True), b"Host: [::1]:8443"),
        (
            "https://user:pw@other.test/x",
            Target("other.test", 443, is_tls=True),
            b"Host: other.test",
        ),
    ],
)
def test_another_url_goes_to_another_target(url: str, target: Target, host: bytes) -> None:
    draft = modified(_INFO, _RAW, {"url": url})
    assert draft.target == target
    lines = draft.request.encode().split(b"\r\n")
    assert lines[0] == b"POST /x HTTP/1.1"
    assert host in lines
    assert b"hOsT: shop.test" not in lines


def test_a_host_header_that_was_asked_for_stays() -> None:
    draft = modified(_INFO, _RAW, {"url": "https://other.test/", "headers": {"Host": "admin.test"}})
    assert draft.target.host == "other.test"
    assert b"\r\nHost: admin.test\r\n" in draft.request.encode()


def test_the_target_is_where_the_request_went_not_what_it_says() -> None:
    draft = modified(_INFO, b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n", {"params": {"a": "1"}})
    assert draft.target == Target("shop.test", 443, is_tls=True)
    assert b"Host: evil.test" in draft.request.encode()


@pytest.mark.parametrize(
    "path",
    ["/admin;x.css?a=1", "/a/../b/%2e%2e", "/a/..;/b;c", '/a|b"<?x={{7*7}}', "//b", "/?q=a%0ab&q="],
)
def test_a_path_is_sent_as_it_is_written(path: str) -> None:
    for request in (
        modified(_INFO, _RAW, {"url": f"https://shop.test{path}"}).request,
        built("GET", f"https://shop.test{path}", {}, "").request,
    ):
        assert request.path == path


def test_changed_parameters_leave_the_others_alone() -> None:
    raw = b"GET /a;v=1?debug&id=1&role=a%20b;c&role=b&id=9&e= HTTP/1.1\r\n\r\n"
    assert _sent(raw, params={"id": "2", "new": "a&b"}).startswith(
        b"GET /a;v=1?debug&id=2&role=a%20b;c&role=b&e=&new=a%26b HTTP/1.1\r\n"
    )


@pytest.mark.parametrize(
    "url", ["shop.test/x", "ftp://shop.test/", "https:///x", "https://t:99999/", "https://[::1/"]
)
def test_an_impossible_url_is_an_error(url: str) -> None:
    with pytest.raises(ProxyError, match="Invalid URL"):
        modified(_INFO, _RAW, {"url": url})


def test_a_misspelled_change_is_an_error_not_an_unchanged_request() -> None:
    with pytest.raises(ProxyError, match=r"'header'.*url, params, headers, body, cookies"):
        modified(_INFO, _RAW, {"header": {"A": "b"}})
    with pytest.raises(ProxyError, match="empty"):
        modified(_INFO, b"", {})


def test_a_vault_fills_only_what_it_changes() -> None:
    draft = modified(
        _INFO, _RAW, {"headers": {"A": "{{x}}"}, "body": "{{b}}", "url": "https://{{h}}/{{p}}"}
    )
    url, headers, body = (
        "https://real.test/1",
        {**draft.request.headers, "A": "secret"},
        "long body",
    )
    filled = draft.filled(url, headers, body)
    assert filled.target.host == "real.test"
    assert filled.request.encode() == (
        b"POST /1 HTTP/1.1\r\nHost: real.test\r\nCookie: sid=1; lang=en\r\nX-Two:a\r\n"
        b"X-Two:  b \r\nA: secret\r\nContent-Length: 9\r\n\r\nlong body"
    )


def test_framing_that_was_asked_for_stays_with_a_secret_in_the_body() -> None:
    changes = {
        "headers": {"Content-Length": "4", "Transfer-Encoding": "chunked"},
        "body": "0\r\n\r\n{{secret:p}}",
    }
    draft = modified(_INFO, _RAW, changes)
    sent = draft.filled(draft.url, draft.request.headers, "0\r\n\r\npw").request.encode()
    assert b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\npw" in sent


def test_a_recorded_path_never_changes_the_host() -> None:
    target = Target("shop.test", 443, is_tls=True)
    assert address(target, "/x") == "https://shop.test/x"
    assert built("GET", address(target, "@evil.test/x"), {}, "").target == target


def test_a_request_from_its_parts() -> None:
    draft = built("PUT", "http://t.test:81/a?b", {"A": "1", "transfer-encoding": "chunked"}, "xy")
    assert draft.target == Target("t.test", 81, is_tls=False)
    assert draft.request.encode() == (
        b"PUT /a?b HTTP/1.1\r\nHost: t.test:81\r\nA: 1\r\nContent-Length: 2\r\n\r\nxy"
    )
    assert built("GET", "http://t/", {"host": "x"}, "").request.encode() == (
        b"GET / HTTP/1.1\r\nhost: x\r\n\r\n"
    )


def test_a_response_is_shown_with_its_real_length() -> None:
    body = "ü" * 8193
    raw = b"HTTP/1.1 201 Created\r\nX-A: b:c\r\nbroken line\r\n\r\n" + body.encode()
    shown = response_summary(raw)
    assert shown is not None
    assert (shown["status_code"], shown["headers"]) == (201, {"X-A": "b:c"})
    assert (shown["length"], shown["body_truncated"]) == (2 * 8193, True)
    assert len(shown["body"]) == 8192


def test_a_secret_at_the_cut_of_a_response_is_masked(monkeypatch: pytest.MonkeyPatch) -> None:
    vault = SecretVault()
    vault.register("token", "tok-123456789")
    monkeypatch.setattr(secrets_vault, "_VAULT", vault)
    raw = b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 8186 + b"tok-123456789"
    shown = response_summary(raw)
    assert shown is not None
    assert "tok-" not in shown["body"]


def test_many_chunks_are_put_together_quickly() -> None:
    chunks = b"1\r\na\r\n" * 200_000 + b"0\r\n\r\n"
    raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks
    begun = time.process_time()
    assert parse_request(raw).content == "a" * 200_000
    assert time.process_time() - begun < 5


@pytest.mark.parametrize("raw", [None, b"", b"garbage", b"HTTP/1.1 abc\r\n\r\n"])
def test_an_unreadable_response_is_none(raw: bytes | None) -> None:
    assert parse_response(raw) is None
    assert response_summary(raw) is None


def test_bytes_that_are_no_text_can_be_shown() -> None:
    printable(parse_request(b"GET /\xff HTTP/1.1\r\n\r\n\xfe").body).encode()
