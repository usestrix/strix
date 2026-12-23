---
name: android_dynamic
description: Iterative Android APK testing on a scan-owned Cuttlefish device through the android MCP connection, including UI, intents, logs, screenshots, and controlled HTTP capture.
---

# Android device testing

Use the standard Strix analysis tools and the `android` MCP connection together.
Call `android_status` first. Record the actual SDK, ABI and fingerprint; do not
substitute Python/java.net URI behavior for Android's implementation. Install
the provided APK with `android_install`, using its path relative to the shared
target directory. The device belongs to this scan and is removed on exit.

## Work loop

1. Inspect the manifest, resources and decompiled code with JADX or other tools.
2. List each exploit precondition: entry point, platform behavior, settings,
   permissions, required arguments and user actions. Establish which ones hold.
3. Submit the exact payload or attacker app, observe what happened, and revise
   failed hypotheses. A shell command's success is not the challenge's success.
4. Use `android_ui` and `android_screenshot` to locate and observe controls.
   `android_shell` can run `am start`, `input tap`, `input text`, `pm clear`, and
   other commands **on this Android device**. Use `android_logs` to diagnose
   rejected intents, crashes, permission failures, and missing components.
5. Use `android_capture_start` and `android_capture_requests` for a controlled
   HTTP receiver. Its loopback URL is reachable from the device via ADB reverse.
   Do not substitute a third-party hostname or send discovered credentials to
   external systems. Plain HTTP may be blocked by the app's network policy;
   changing the app to allow it is not evidence about the original APK.
6. Preserve the original APK. Build attacker apps using tools installed in the
   Linux sandbox, then copy the output APK into the shared target directory
   so `android_install` can install it. The MCP server does not execute host
   build scripts. Do not expect paths elsewhere in the sandbox to exist on the host.

## Evidence and restrictions

Distinguish test setup from attacker capability. A root shell, `run-as`, direct
file modification, or a privileged intent is not a valid exploit when the
challenge allows only ordinary user input. Device automation may reproduce
allowed taps and typing, but must not replace missing exploit logic. Coordinate
with other agents before changing app state: all tools share the same device.

For every proposed solution, check the exact Android/library validation chain,
including navigation graph IDs, parcelables, Intent data/ClipData, URI grants,
WebView defaults, file-existence guards, and feasible interaction timing.
Report observed results separately from hypotheses. Never describe a token as
exfiltrated merely because it was read from decompiled source. Keep failed
attempts and use their feedback. Screenshots, command output, device metadata,
installed APK snapshots and capture requests are retained in the host device
state directory reported by `android_status`; cite them in the final report.
