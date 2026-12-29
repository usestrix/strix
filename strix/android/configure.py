"""Generate a per-workspace Android MCP connection for a normal Strix scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from strix.android.device import DeviceConfig
from strix.android.redroid import DEFAULT_IMAGE, DEFAULT_RUNTIME
from strix.tools.mcp.config import McpConnectionConfig


def write_config(config: DeviceConfig, shared_dir: Path, output: Path) -> Path:
    shared_dir = shared_dir.expanduser().resolve(strict=True)
    output = output.expanduser().resolve()
    if not shared_dir.is_dir() or output.is_relative_to(shared_dir):
        raise ValueError("Use a shared directory and keep MCP/device configuration outside it")
    if config.state_dir.is_relative_to(shared_dir):
        raise ValueError("Keep Android state and evidence outside the writable target directory")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    device_path = output / "device.json"
    device_path.write_text(config.model_dump_json(indent=2) + "\n")
    connection = McpConnectionConfig(
        name="android",
        transport="stdio",
        command=sys.executable,
        args=[
            "-P",  # keep a scanned repository's own strix package off sys.path
            "-m",
            "strix.android.mcp",
            "--config",
            str(device_path),
            "--shared-dir",
            str(shared_dir),
        ],
        env={"PYTHONPATH": str(Path(__file__).resolve().parents[2])},
        session_timeout_seconds=900,
        max_concurrent_calls=1,
        active_tools=[
            "android_status",
            "android_install",
            "android_shell",
            "android_screenshot",
            "android_proxy_start",
            "android_frida_start",
        ],
        notes=(
            "Dedicated redroid Android device for this scan. Start with android_status. "
            "Install APKs by path relative to the shared target directory. "
            "Supports UI/ADB interaction, HTTP/HTTPS network capture proxy, and Frida "
            "runtime instrumentation. Use device feedback to revise exploits; preserve "
            "challenge restrictions."
        ),
    )
    mcp = output / "mcp.json"
    mcp.write_text(json.dumps([connection.model_dump(exclude_none=True)], indent=2) + "\n")
    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="Locally available redroid image")
    parser.add_argument(
        "--runtime",
        default=DEFAULT_RUNTIME,
        help=(
            "OCI runtime for the device: a microVM runtime on Linux (default: Kata Containers); "
            "empty on macOS and Windows uses the Docker VM's default runtime"
        ),
    )
    parser.add_argument("--shared-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".strix/android")
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--adb", default="adb")
    parser.add_argument(
        "--frida-server",
        type=Path,
        default=None,
        help=(
            "Path to a decompressed frida-server binary (or directory of ABI-keyed binaries) "
            "pushed to the device on demand when Frida tools are used"
        ),
    )
    parser.add_argument(
        "--upstream-proxy",
        default=None,
        help="Optional upstream HTTP proxy (host:port) to chain captured Android proxy traffic to",
    )
    args = parser.parse_args()
    config = DeviceConfig(
        image=args.image,
        runtime=args.runtime,
        state_dir=args.state_dir,
        docker=args.docker,
        adb=args.adb,
        frida_server=args.frida_server,
        upstream_proxy=args.upstream_proxy,
    )
    mcp = write_config(config, args.shared_dir, args.output)
    print(f"Android MCP configuration: {mcp}")  # noqa: T201


if __name__ == "__main__":
    main()
