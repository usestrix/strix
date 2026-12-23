---
name: jadx
description: Use the sandbox JADX CLI to decode Android APK manifests/resources and decompile DEX into Java-like code, with bounded resources, partial-failure recovery, and evidence-preserving static review.
---

# JADX CLI Playbook

JADX is available only in the experimental Android sandbox image. Invoke it
through the existing terminal tool; no GUI or host-side APK parsing is needed.
Official documentation: https://github.com/skylot/jadx
Pair with `android_static` for security methodology and reporting boundaries.

## First pass

Locate the supplied APK under the target's sandbox path; do not assume the host
path exists. Use a new writable directory outside the target for each attempt.
Check `jadx --version` and `jadx --help` before relying on optional flags.

```bash
apk=/workspace/target/allsafe.apk  # replace with the actual in-scope path
out=/workspace/android-review
mkdir -p "$out"
sha256sum "$apk" > "$out/apk.sha256"
jadx --version > "$out/jadx.version"
# Start conservatively; later JVM options override the launcher defaults.
timeout --kill-after=15s 300s env JADX_OPTS='-Xms64m -Xmx512m' \
  jadx --threads-count 1 --output-dir "$out/decompiled" "$apk" \
  > "$out/jadx.log" 2>&1
rc=$?
printf '%s\n' "$rc" > "$out/jadx.exit"
tail -n 40 "$out/jadx.log"
```

Do not pipe decompilation through `head` or conceal its exit code with `|| true`:
timeouts (124), forced kills, memory failures, and partial output matter. The
terminal tool's own timeout may return a running process; wait for that process
before inspecting final output or starting a duplicate decompilation.
The heap cap does not cap JVM native memory or total process RSS. Check the
sandbox limit **and** available Docker VM memory; other containers and Strix's
own services need headroom. Increase the heap (for example to 2 GiB) only when
resources justify it. A 137/SIGKILL can indicate container/VM OOM: preserve the
log, avoid repeated full retries under memory pressure, and try resource-only
triage or report the infrastructure blocker. Do not stop unrelated containers or
change the person's Docker VM configuration. Check disk use before processing
large or suspicious archives.

Inspect `decompiled/resources/AndroidManifest.xml`, decoded `res/xml` and
`res/values`, assets, and `decompiled/sources/<app-package>`. Keep terminal output
bounded (`rg -n -m 20`, scoped paths, small line slices); do not dump all sources.
Inventory multidex and app packages before restricting the review to one package.

## Partial failures and obfuscation

- In JADX 1.5.7, exit `0` is a normal finish; `1` is an argument/process error;
  `2` means no usable classes with source-only processing; `3` means output was
  saved but decompilation errors occurred. Exit `3` is not by itself an OOM or
  total failure. Inspect affected classes/methods, record partial coverage, and
  retain usable output rather than abandoning the APK.
- A nonzero exit can still leave useful manifest/resources and source files.
  Record the log and missing coverage; do not label it a successful full decode.
- If code decompilation blocks manifest triage, retry into a **new** directory
  with `--no-src` to decode resources only. This still loads DEX classes in
  JADX 1.5.7; it does not by itself solve loading-time heap exhaustion. For a
  manifest/resource-only recovery, confirm `--disable-plugins` in help and add
  `--disable-plugins dex-input` to skip DEX loading. Record that code was not
  analyzed; resource references to code may be unresolved in this mode.
- Retry only implicated classes with `--single-class <fully.qualified.Class>` and
  a new `--output-dir`. Use `--decompilation-mode simple` or `fallback` if help
  confirms support; preserve the failed/default output for comparison.
- Do not report a generated `UnsupportedOperationException("Method not
  decompiled")` as application behavior. Verify ambiguous reconstructed control
  flow against JADX's fallback/instruction output or mark it unresolved.
- Preserve original identifiers. `--deobf` can improve readability but generated
  aliases are not original source names; record any mapping and avoid mixing
  aliases with original component names in evidence.
- Do not export/build a Gradle project, run APK code, disable archive safety
  checks, install plugins, or fetch alternative decompilers for this prototype.
- Share one initial decode across specialists; avoid multiple full-APK JVMs
  competing for memory. JADX does not establish runtime exploitability and does
  not cover native `.so` implementations or dynamically downloaded code.
