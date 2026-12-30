---
name: android_dynamic
description: Iterative Android APK testing on an Android Emulator (AVD) or attached ADB device through the android MCP connection, including UI, intents, emulator console controls, logs, screenshots, automatic Caido HTTP/HTTPS proxy routing, and controlled HTTP capture.
---

# Android device testing

Use the standard Strix analysis tools and the `android` MCP connection together.
Call `android_status` first. Record the actual SDK, ABI, fingerprint, and whether
`adbd` is rooted; do not substitute Python/java.net URI behavior for Android's
implementation. Install the provided APK (or a directory of split APKs) with
`android_install`, using its path relative to the shared target directory. An
owned AVD runs read-only and is shut down on exit; an attached ADB device is
only detached.

## Work loop

1. Inspect the manifest, resources and decompiled code with JADX or other tools.
2. List each exploit precondition: entry point, platform behavior, settings,
   permissions, required arguments and user actions. Establish which ones hold.
3. Submit the exact payload or attacker app, observe what happened, and revise
   failed hypotheses. A shell command's success is not the challenge's success.
4. Use `android_ui` and `android_screenshot` to locate and observe controls.
   `android_shell` can run `am start`, `input tap`, `input text`, `pm clear`, and
   other commands **on this Android device**. Use `android_emu` on AVDs for
   biometrics (`finger touch 1`), GPS (`geo fix <lon> <lat>`), SMS (`sms send`),
   and sensor/network controls. Use `android_logs` to diagnose rejected intents,
   crashes, permission failures, and missing components.
5. **Network capture (Caido via `adb reverse`):** Android routing requires a
   dedicated proxy-only listener and successful CA installation. Check
   `proxy.enabled` and `proxy.https_capture` in `android_status`. If routing is
   unavailable, report the coverage gap and any `proxy.ca_error`.
   Inspect and replay captured app traffic using
   the standard Caido proxy tools (`list_requests`, `view_request`,
   `repeat_request`) or `caido_api` in the sandbox. Installing a system CA is
   for traffic observation — do not report MITM/TLS bypass on a path that only
   worked because the test CA was installed. Certificate-pinned or
   proxy-unaware traffic will not be decrypted by system proxy routing.
6. **Controlled HTTP callback receiver:** use `android_capture_start` and
   `android_capture_requests` for a loopback HTTP sink reachable from the device
   via ADB reverse. Do not substitute a third-party hostname or send discovered
   credentials to external systems. Plain HTTP may be blocked by the app's
   network policy; changing the app to allow it is not evidence about the
   original APK.
7. Preserve the original APK. Build attacker apps using tools installed in the
   Linux sandbox, then copy the output APK into the shared target directory
   so `android_install` can install it. The MCP server does not execute host
   build scripts. Do not expect paths elsewhere in the sandbox to exist on the host.

## Multi-agent coordination

All agents share ONE Android device over the `android` MCP connection: tool
calls are serialized, and the UI screen, installed app data, and `global
http_proxy` are shared. Run static APK analysis (`jadx`, `apktool`,
`androguard`) and backend API testing in parallel, but assign only ONE dynamic
device subagent at a time to drive UI state or change app state so subagents do
not clobber each other.

## Evidence and restrictions

Distinguish test setup from attacker capability. A root shell, `run-as`, direct
file modification, an injected test CA, or a privileged intent is not a valid
exploit when the challenge allows only ordinary user input. Device automation
may reproduce allowed taps and typing, but must not replace missing exploit
logic.

For every proposed solution, check the exact Android/library validation chain,
including navigation graph IDs, parcelables, Intent data/ClipData, URI grants,
WebView defaults, file-existence guards, and feasible interaction timing.
Report observed results separately from hypotheses. Never describe a token as
exfiltrated merely because it was read from decompiled source. Keep failed
attempts and use their feedback. Screenshots, command output, device metadata,
installed APK snapshots, and capture requests are retained in the host device
state directory reported by `android_status`; cite them in the final report.
