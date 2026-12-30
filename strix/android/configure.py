"""Generate a per-workspace Android MCP connection for a normal Strix scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from strix.android import worker_flags
from strix.android.device import DeviceConfig
from strix.tools.mcp.config import McpConnectionConfig


def write_config(
    config: DeviceConfig, shared_dir: Path, output: Path, *, pin_state_dir: bool = False
) -> Path:
    shared_dir = shared_dir.expanduser().resolve(strict=True)
    output = output.expanduser().resolve()
    if not shared_dir.is_dir() or output.is_relative_to(shared_dir):
        raise ValueError("Use a shared directory and keep MCP/device configuration outside it")
    if config.state_dir.is_relative_to(shared_dir):
        raise ValueError("Keep Android state and evidence outside the writable target directory")
    if config.proxy_ca_cert is not None and config.proxy_ca_cert.is_relative_to(shared_dir):
        raise ValueError("Keep proxy CA certificate outside the writable target directory")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    device_path = output / "device.json"
    device_path.write_text(config.model_dump_json(indent=2) + "\n")
    python_flags = worker_flags()
    env = {"PYTHONPATH": str(Path(__file__).resolve().parents[2])} if python_flags else {}
    if pin_state_dir:
        env["STRIX_ANDROID_STATE_DIR"] = str(config.state_dir)
    connection = McpConnectionConfig(
        name="android",
        transport="stdio",
        command=sys.executable,
        args=[
            *python_flags,
            "strix.android.mcp",
            "--config",
            str(device_path),
            "--shared-dir",
            str(shared_dir),
        ],
        env=env,
        session_timeout_seconds=900,
        max_concurrent_calls=1,
        active_tools=[
            "android_status",
            "android_install",
            "android_shell",
            "android_screenshot",
        ],
        notes=(
            "Dedicated Android device for this scan. Start with android_status. "
            "Install APKs by path relative to the shared target directory. "
            "Supports UI/ADB interaction and AVD console controls (GPS/SMS/biometrics); "
            "HTTP/HTTPS traffic is automatically routed to Caido on boot via adb reverse. "
            "Use device feedback to revise exploits; preserve challenge restrictions."
        ),
    )
    mcp = output / "mcp.json"
    mcp.write_text(json.dumps([connection.model_dump(exclude_none=True)], indent=2) + "\n")
    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--avd",
        default=None,
        help="Android AVD name to boot headlessly (from `emulator -list-avds`)",
    )
    parser.add_argument(
        "--serial",
        default=None,
        help="Attach to an already-running emulator or physical device by ADB serial",
    )
    parser.add_argument("--shared-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".strix/android")
    parser.add_argument("--emulator", default="emulator")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--snapshot", default=None, help="Optional AVD snapshot name to load")
    parser.add_argument(
        "--window",
        action="store_true",
        help="Show the Android Emulator GUI window instead of running headless (-no-window)",
    )
    parser.add_argument("--gpu", default="auto", help="Android Emulator GPU mode (default: auto)")
    parser.add_argument("--cores", type=int, default=2, help="Virtual CPU cores (default: 2)")
    parser.add_argument(
        "--memory-mb", type=int, default=3072, help="Emulator RAM in MiB (default: 3072)"
    )
    parser.add_argument(
        "--no-root",
        action="store_true",
        help="Skip attempting `adb root` after boot",
    )
    parser.add_argument(
        "--proxy-port",
        type=int,
        default=None,
        help="Optional host loopback proxy port (e.g. Caido) to wire via adb reverse on boot",
    )
    parser.add_argument(
        "--proxy-ca-cert",
        type=Path,
        default=None,
        help="Optional PEM Root CA certificate to install on Android when --proxy-port is set",
    )
    args = parser.parse_args()
    config = DeviceConfig(
        backend="adb" if args.serial and not args.avd else "avd",
        avd=args.avd,
        serial=args.serial,
        emulator=args.emulator,
        adb=args.adb,
        headless=not args.window,
        gpu=args.gpu,
        snapshot=args.snapshot,
        cores=args.cores,
        memory_mb=args.memory_mb,
        root=not args.no_root,
        state_dir=args.state_dir,
        proxy_port=args.proxy_port,
        proxy_ca_cert=args.proxy_ca_cert,
    )
    mcp = write_config(config, args.shared_dir, args.output)
    print(f"Android MCP configuration: {mcp}")  # noqa: T201


if __name__ == "__main__":
    main()
