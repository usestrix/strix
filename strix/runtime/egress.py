"""Put an enforcing proxy in front of Caido inside the sandbox.

The sandbox's ``http(s)_proxy`` points at Caido on a fixed port, and the
container's environment is fixed when it is created, so the only place an
enforcing proxy can listen is that same port. Starting one therefore means
moving Caido: the entrypoint's ``caido-cli`` is stopped, restarted on a private
loopback port, and the guard takes the public port and forwards to it. This is
the same substitution :func:`strix.runtime.caido_bootstrap.start_proxy_fallback`
already performs when Caido cannot be bootstrapped, so nothing new is required
of the image.

Proxy capture is unchanged: allowed traffic reaches Caido exactly as before.
What changes is that an out-of-scope request is refused at the guard and never
reaches Caido at all.
"""

from __future__ import annotations

import io
import logging
import shlex
from pathlib import Path
from typing import TYPE_CHECKING

from strix.core import host_scope as host_scope_module
from strix.runtime import egress_guard as egress_guard_module


if TYPE_CHECKING:
    from agents.sandbox.session import BaseSandboxSession

    from strix.core.host_scope import HostScope


logger = logging.getLogger(__name__)


# Fixed, non-user-writable path inside the sandbox.
GUARD_DIR = "/tmp/strix-guard"  # noqa: S108
GUARD_LOG = f"{GUARD_DIR}/egress.log"
CAIDO_LOG = f"{GUARD_DIR}/caido.log"
GUARD_PROCESS_LOG = f"{GUARD_DIR}/guard.log"

# Where Caido listens once the guard owns the port the proxy env names.
PRIVATE_CAIDO_PORT = 48082

_START_SCRIPT = """set -eu
for _ in $(seq 200); do [ -e /etc/profile.d/proxy.sh ] && break; sleep 0.25; done
sudo pkill -x caido-cli 2>/dev/null || true
for _ in $(seq 80); do
  if ! (exec 3<>/dev/tcp/127.0.0.1/%(guard_port)s) 2>/dev/null; then break; fi
  sleep 0.25
done
UI_ARGS=()
if [ -n "${STRIX_CAIDO_ALLOWED_DOMAINS:-}" ]; then
  IFS=',' read -ra _domains <<< "$STRIX_CAIDO_ALLOWED_DOMAINS"
  for _d in "${_domains[@]}"; do
    if [ -n "$_d" ]; then UI_ARGS+=(--ui-domain "$_d"); fi
  done
fi
setsid nohup caido-cli --listen 127.0.0.1:%(caido_port)s --allow-guests --no-logging \\
  --no-open "${UI_ARGS[@]}" --import-ca-cert /app/certs/ca.p12 --import-ca-cert-pass "" \\
  >%(caido_log)s 2>&1 </dev/null &
for _ in $(seq 120); do
  code=$(curl -sS --noproxy '*' -o /dev/null -w "%%{http_code}" \
    http://127.0.0.1:%(caido_port)s/graphql || true)
  case "$code" in 200|400) break;; esac
  sleep 0.5
done
setsid nohup python3 %(guard_dir)s/egress_guard.py --allow %(allow)s \\
  --listen-port %(guard_port)s --upstream-port %(caido_port)s --log %(guard_log)s \\
  >%(guard_process_log)s 2>&1 </dev/null &
for _ in $(seq 80); do
  if (exec 3<>/dev/tcp/127.0.0.1/%(guard_port)s) 2>/dev/null; then exit 0; fi
  sleep 0.25
done
echo "strix: the host-scope guard did not start" >&2
cat %(guard_process_log)s >&2 || true
exit 1
"""


def _module_source(module_file: str | None) -> bytes:
    if not module_file:
        raise RuntimeError("cannot locate the host-scope guard sources to copy into the sandbox")
    return Path(module_file).read_bytes()


async def start_egress_guard(
    session: BaseSandboxSession,
    *,
    scope: HostScope,
    guard_port: int,
    caido_port: int = PRIVATE_CAIDO_PORT,
) -> None:
    """Start the guard in the sandbox, with Caido behind it.

    Raises :class:`RuntimeError` when the guard cannot be started: a scan that
    asked for a host scope must not fall back to running without one.
    """
    await session.exec("mkdir", "-p", GUARD_DIR, timeout=30)
    for name, module in (
        ("host_scope.py", host_scope_module),
        ("egress_guard.py", egress_guard_module),
    ):
        await session.write(
            Path(GUARD_DIR) / name,
            io.BytesIO(_module_source(getattr(module, "__file__", None))),
        )

    script = _START_SCRIPT % {
        "guard_port": guard_port,
        "caido_port": caido_port,
        "guard_dir": GUARD_DIR,
        "guard_log": GUARD_LOG,
        "caido_log": CAIDO_LOG,
        "guard_process_log": GUARD_PROCESS_LOG,
        "allow": shlex.quote(",".join(scope.entries())),
    }
    result = await session.exec("bash", "-c", script, timeout=180)
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace")[:2000]
        raise RuntimeError(f"host-scope guard failed to start in the sandbox: {stderr}")
    logger.info("Host-scope guard started (guard=%s, caido=%s)", guard_port, caido_port)
