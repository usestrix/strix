"""Wire an Android device directly to a host loopback proxy (Caido) via ADB reverse."""

from __future__ import annotations

import contextlib
import hashlib
import shlex
import subprocess
from typing import TYPE_CHECKING, Any

from cryptography import x509


if TYPE_CHECKING:
    from pathlib import Path

    from strix.android.device import AndroidDevice


def validate_proxy_port(port: int | None) -> int | None:
    """Validate an optional host loopback TCP port (e.g. Caido's exposed port)."""
    if port is None:
        return None
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError(f"proxy_port must be an integer between 1 and 65535, got {port!r}")
    return port


def android_cert_hash(cert: x509.Certificate) -> str:
    """Return Android's ``<subject_hash_old>`` filename prefix for a CA certificate."""
    digest = hashlib.md5(cert.subject.public_bytes(), usedforsecurity=False).digest()
    return f"{int.from_bytes(digest[:4], 'little'):08x}"


def install_ca_on_device(device: AndroidDevice, ca_cert_path: Path) -> dict[str, Any]:
    """Install a PEM Root CA into Android's system and APEX Conscrypt trust stores."""
    resolved = ca_cert_path.expanduser().resolve()
    if not resolved.is_file():
        raise ValueError(f"Proxy CA certificate not found: {resolved}")
    cert = x509.load_pem_x509_certificate(resolved.read_bytes())
    ca_hash = android_cert_hash(cert)

    device_ca_tmp = "/data/local/tmp/strix-ca.pem"
    cert_name = f"{ca_hash}.0"
    device._adb_raw("push", str(resolved), device_ca_tmp, timeout=30)
    script = (
        f"STAGE=/data/local/tmp/strix-cacerts; CERT={shlex.quote(cert_name)}; "
        'mkdir -p "$STAGE" && '
        "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
        '  cp -f /apex/com.android.conscrypt/cacerts/* "$STAGE/" 2>/dev/null || true; '
        "else "
        '  cp -f /system/etc/security/cacerts/* "$STAGE/" 2>/dev/null || true; '
        "fi && "
        f'cp -f {shlex.quote(device_ca_tmp)} "$STAGE/$CERT" && '
        'chmod 0755 "$STAGE" && chmod 0644 "$STAGE/$CERT" && '
        'chown 0:0 "$STAGE/$CERT" 2>/dev/null || true; '
        'chcon u:object_r:system_file:s0 "$STAGE/$CERT" 2>/dev/null || true; '
        "STORES=''; "
        'if [ ! -f "/system/etc/security/cacerts/$CERT" ]; then '
        '  mount --bind "$STAGE" /system/etc/security/cacerts && STORES="$STORES system"; '
        'else STORES="$STORES system"; fi; '
        "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
        '  if [ ! -f "/apex/com.android.conscrypt/cacerts/$CERT" ]; then '
        '    mount --bind "$STAGE" /apex/com.android.conscrypt/cacerts '
        '      && STORES="$STORES conscrypt"; '
        '  else STORES="$STORES conscrypt"; fi; '
        "  if command -v nsenter >/dev/null 2>&1; then "
        "    for zpid in $(pidof zygote64 zygote 2>/dev/null); do "
        "      nsenter --mount=/proc/$zpid/ns/mnt -- "
        '        mount --bind "$STAGE" /apex/com.android.conscrypt/cacerts 2>/dev/null '
        '        && STORES="$STORES zygote:$zpid" || true; '
        "    done; "
        "  fi; "
        "fi; "
        'echo "STORES:$STORES"'
    )
    output = device._adb_raw("shell", script, timeout=30).decode(errors="replace")
    stores: list[str] = []
    for line in output.splitlines():
        if line.startswith("STORES:"):
            stores = line.removeprefix("STORES:").split()
    return {
        "ca_installed": bool(stores),
        "ca_hash": ca_hash,
        "ca_cert_path": str(resolved),
        "stores": stores,
    }


def wire_proxy(
    device: AndroidDevice, port: int, ca_cert_path: Path | None = None
) -> dict[str, Any]:
    """Tunnel Android's system HTTP proxy to host loopback ``port`` via ``adb reverse``."""
    validated_port = validate_proxy_port(port)
    if validated_port is None:
        raise ValueError("proxy_port is required")
    disabled = {
        "enabled": False,
        "host_port": validated_port,
        "ca_installed": False,
        "ca_stores": [],
        "https_capture": False,
    }
    if ca_cert_path is None:
        return {**disabled, "ca_error": "Proxy CA certificate unavailable"}
    try:
        ca_info = install_ca_on_device(device, ca_cert_path)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return {**disabled, "ca_error": str(error)}
    if not ca_info["ca_installed"]:
        return {**disabled, "ca_error": "No Android trust store accepted the proxy CA"}

    device._adb_raw("reverse", f"tcp:{validated_port}", f"tcp:{validated_port}", timeout=15)
    try:
        device._adb_raw(
            "shell",
            "settings",
            "put",
            "global",
            "http_proxy",
            f"127.0.0.1:{validated_port}",
            timeout=15,
        )
    except BaseException:
        unwire_proxy(device, validated_port)
        raise
    return {
        "enabled": True,
        "proxy_url": f"http://127.0.0.1:{validated_port}",
        "host_port": validated_port,
        "ca_installed": True,
        "ca_stores": ca_info["stores"],
        "ca_hash": ca_info["ca_hash"],
        "https_capture": True,
    }


def unwire_proxy(device: AndroidDevice, port: int) -> None:
    """Clear Android's ``global http_proxy`` setting and remove the ``adb reverse`` tunnel."""
    with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
        device._adb_raw("shell", "settings", "put", "global", "http_proxy", ":0", timeout=15)
    with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
        device._adb_raw("reverse", "--remove", f"tcp:{port}", timeout=15)
