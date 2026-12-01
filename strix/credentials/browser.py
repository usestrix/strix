"""Direct browser credential injection via ``agent-browser`` and Chromium CDP inside the sandbox."""

from __future__ import annotations

import base64
import json
import re
from typing import TYPE_CHECKING, Any, Protocol

from strix.credentials.redactor import redact_text, register_secret


if TYPE_CHECKING:
    from pathlib import Path


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PEM_LINE_RE = re.compile(r"^-----(?:BEGIN|END) [^-]+-----$")
_DEFAULT_BROWSER_TIMEOUT_S = 30.0


class BrowserInjectionError(RuntimeError):
    """Failed to inspect or drive the agent's browser inside the sandbox."""


class _ExecResult(Protocol):
    stdout: bytes
    stderr: bytes
    exit_code: int

    def ok(self) -> bool: ...


class _SandboxSession(Protocol):
    async def exec(
        self,
        *command: str | Path,
        timeout: float | None = None,
        shell: bool | list[str] = True,
    ) -> _ExecResult: ...


def _validate_selector(selector: str) -> str:
    cleaned = selector.strip()
    if not cleaned:
        raise BrowserInjectionError("Selector / element ref must not be empty.")
    if cleaned.startswith("-"):
        raise BrowserInjectionError(f"Invalid selector/ref {selector!r}: must not start with '-'.")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise BrowserInjectionError("Selector / element ref contains control characters.")
    return cleaned


def _validate_session_name(session: str | None) -> str | None:
    if session is None:
        return None
    cleaned = session.strip()
    if not cleaned:
        return None
    if not _SESSION_NAME_RE.match(cleaned):
        raise BrowserInjectionError(
            f"Invalid browser session name {session!r}: use letters, digits, '.', '_', or '-'."
        )
    return cleaned


def _validate_cdp_port(cdp_port: int | None) -> int | None:
    if cdp_port is None:
        return None
    if isinstance(cdp_port, bool) or not (1 <= cdp_port <= 65535):
        raise BrowserInjectionError(f"Invalid cdp_port {cdp_port!r}: must be 1-65535.")
    return cdp_port


def _agent_browser_prefix(*, session: str | None = None, cdp_port: int | None = None) -> list[str]:
    argv = ["agent-browser"]
    valid_session = _validate_session_name(session)
    valid_port = _validate_cdp_port(cdp_port)
    if valid_session:
        argv.extend(["--session", valid_session])
    if valid_port is not None:
        argv.extend(["--cdp", str(valid_port)])
    return argv


async def _run_agent_browser(
    sandbox_session: _SandboxSession,
    args: list[str],
    *,
    timeout: float = _DEFAULT_BROWSER_TIMEOUT_S,
) -> str:
    result = await sandbox_session.exec(*args, timeout=timeout, shell=False)
    stdout = redact_text(result.stdout.decode("utf-8", errors="replace").strip())
    stderr = redact_text(result.stderr.decode("utf-8", errors="replace").strip())
    if not result.ok():
        detail = stderr or stdout or f"exit status {result.exit_code}"
        raise BrowserInjectionError(f"agent-browser command failed: {detail[:400]}")
    return stdout


async def get_browser_url(
    sandbox_session: _SandboxSession,
    *,
    session: str | None = None,
    cdp_port: int | None = None,
) -> str:
    """Return the active page URL of the agent's ``agent-browser`` instance."""
    argv = [*_agent_browser_prefix(session=session, cdp_port=cdp_port), "get", "url"]
    url = await _run_agent_browser(sandbox_session, argv)
    # agent-browser may print multiple lines on startup; take the last non-empty line.
    lines = [line.strip() for line in url.splitlines() if line.strip()]
    if not lines:
        raise BrowserInjectionError(
            "Browser returned an empty URL. Open the target login page with "
            "`agent-browser open <url>` first."
        )
    return lines[-1]


async def fill_browser_fields(
    sandbox_session: _SandboxSession,
    field_values: list[tuple[str, str]],
    *,
    session: str | None = None,
    cdp_port: int | None = None,
    submit: str | bool = False,
) -> tuple[int, bool]:
    """Fill ``(selector_or_ref, secret_value)`` pairs directly into the browser page.

    Uses ``shell=False`` so secret values never touch shell interpolation, bash
    history, or persistent container environment variables. Returns
    ``(filled_count, submitted)``.
    """
    if not field_values:
        raise BrowserInjectionError("At least one field-to-selector mapping is required.")

    prefix = _agent_browser_prefix(session=session, cdp_port=cdp_port)
    validated_pairs = [(_validate_selector(sel), val) for sel, val in field_values]

    submit_selector: str | None = None
    submit_enter = False
    if isinstance(submit, str) and submit.strip():
        submit_selector = _validate_selector(submit)
    elif submit is True:
        submit_enter = True

    filled = 0
    for selector, value in validated_pairs:
        await _run_agent_browser(sandbox_session, [*prefix, "fill", selector, value])
        filled += 1

    submitted = False
    if submit_selector is not None:
        await _run_agent_browser(sandbox_session, [*prefix, "click", submit_selector])
        submitted = True
    elif submit_enter:
        await _run_agent_browser(sandbox_session, [*prefix, "press", "Enter"])
        submitted = True

    return filled, submitted


def normalize_pkcs8_private_key_b64(raw_key: str) -> str:
    """Normalize a raw Base64 or PEM-encoded PKCS#8 DER private key into Base64."""
    stripped = raw_key.strip()
    if not stripped:
        raise BrowserInjectionError("Test passkey private key is empty.")
    lines = [
        line.strip()
        for line in stripped.splitlines()
        if line.strip() and not _PEM_LINE_RE.match(line.strip())
    ]
    compact = "".join(lines)
    try:
        decoded = base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise BrowserInjectionError(
            "Test passkey private key must be Base64-encoded PKCS#8 DER (or PKCS#8 PEM)."
        ) from exc
    if len(decoded) < 32:
        raise BrowserInjectionError("Test passkey private key is too short to be valid PKCS#8 DER.")
    canonical = base64.b64encode(decoded).decode("ascii")
    register_secret(canonical)
    return canonical


# Stdlib-only CDP WebSocket helper executed inside the sandbox to call
# WebAuthn.enable / WebAuthn.addVirtualAuthenticator / WebAuthn.addCredential
# on a Chromium instance listening on 127.0.0.1:<cdp_port>.
_CDP_WEBAUTHN_SCRIPT = r"""
import base64, hashlib, json, os, socket, struct, sys, urllib.request
from urllib.parse import urlsplit

port = int(sys.argv[1])
payload = json.loads(sys.argv[2])

with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=10) as resp:
    targets = json.loads(resp.read().decode("utf-8"))

page = next(
    (t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")),
    None,
)
if page is None:
    sys.stderr.write("No active CDP page target found on localhost:" + str(port) + "\n")
    sys.exit(2)

ws_url = urlsplit(page["webSocketDebuggerUrl"])
host = ws_url.hostname or "127.0.0.1"
ws_port = ws_url.port or port
path = ws_url.path + (f"?{ws_url.query}" if ws_url.query else "")

sock = socket.create_connection((host, ws_port), timeout=10)
key = base64.b64encode(os.urandom(16)).decode("ascii")
req = (
    f"GET {path} HTTP/1.1\r\n"
    f"Host: {host}:{ws_port}\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    f"Sec-WebSocket-Key: {key}\r\n"
    "Sec-WebSocket-Version: 13\r\n\r\n"
)
sock.sendall(req.encode("ascii"))
buf = b""
while b"\r\n\r\n" not in buf:
    chunk = sock.recv(4096)
    if not chunk:
        raise RuntimeError("CDP WebSocket handshake closed")
    buf += chunk
header, leftover = buf.split(b"\r\n\r\n", 1)
if b"101 " not in header.splitlines()[0]:
    raise RuntimeError("CDP WebSocket upgrade rejected")

def _recv_exact(n):
    global leftover
    while len(leftover) < n:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("CDP WebSocket closed unexpectedly")
        leftover += chunk
    data, leftover = leftover[:n], leftover[n:]
    return data

def _send_text(text):
    data = text.encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])
    length = len(data)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(bytes(header) + masked)

def _recv_message():
    while True:
        b1, b2 = _recv_exact(2)
        opcode = b1 & 0x0F
        is_masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", _recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(8))[0]
        mask_key = _recv_exact(4) if is_masked else None
        body = _recv_exact(length)
        if mask_key is not None:
            body = bytes(b ^ mask_key[i % 4] for i, b in enumerate(body))
        if opcode == 0x8:
            raise RuntimeError("CDP WebSocket closed by browser")
        if opcode == 0x9:
            continue
        if opcode == 0x1:
            return json.loads(body.decode("utf-8"))

msg_id = 0
def _cdp(method, params=None):
    global msg_id
    msg_id += 1
    _send_text(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
    while True:
        reply = _recv_message()
        if reply.get("id") == msg_id:
            if "error" in reply:
                raise RuntimeError(f"CDP {method} failed: {reply['error']}")
            return reply.get("result", {})

try:
    _cdp("WebAuthn.enable", {"enableUI": False})
    auth = _cdp(
        "WebAuthn.addVirtualAuthenticator",
        {
            "options": {
                "protocol": "ctap2",
                "transport": "internal",
                "hasResidentKey": True,
                "hasUserVerification": True,
                "isUserVerified": True,
                "automaticPresenceSimulation": True,
            }
        },
    )
    auth_id = auth["authenticatorId"]
    cred = {
        "credentialId": payload["credentialId"],
        "isResidentCredential": True,
        "rpId": payload["rpId"],
        "privateKey": payload["privateKey"],
        "signCount": 0,
    }
    if payload.get("userHandle"):
        cred["userHandle"] = payload["userHandle"]
    _cdp("WebAuthn.addCredential", {"authenticatorId": auth_id, "credential": cred})
    print(json.dumps({"ok": True, "rpId": payload["rpId"]}))
finally:
    sock.close()
"""


async def register_cdp_test_passkey(
    sandbox_session: _SandboxSession,
    *,
    cdp_port: int,
    credential_id: str,
    rp_id: str,
    private_key_b64: str,
    user_handle: str | None = None,
    timeout: float = _DEFAULT_BROWSER_TIMEOUT_S,
) -> None:
    """Register a dedicated test passkey into Chromium via CDP ``WebAuthn.addCredential``."""
    valid_port = _validate_cdp_port(cdp_port)
    assert valid_port is not None
    normalized_key = normalize_pkcs8_private_key_b64(private_key_b64)

    payload: dict[str, Any] = {
        "credentialId": credential_id.strip(),
        "rpId": rp_id.strip().lower(),
        "privateKey": normalized_key,
    }
    if user_handle and user_handle.strip():
        payload["userHandle"] = user_handle.strip()

    result = await sandbox_session.exec(
        "python3",
        "-c",
        _CDP_WEBAUTHN_SCRIPT,
        str(valid_port),
        json.dumps(payload),
        timeout=timeout,
        shell=False,
    )
    stdout = redact_text(result.stdout.decode("utf-8", errors="replace").strip())
    stderr = redact_text(result.stderr.decode("utf-8", errors="replace").strip())
    if not result.ok():
        detail = stderr or stdout or f"exit status {result.exit_code}"
        raise BrowserInjectionError(f"CDP WebAuthn setup failed: {detail[:400]}")
