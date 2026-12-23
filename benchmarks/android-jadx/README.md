# Android/JADX prototype

This experiment uses the **existing Strix harness and terminal tool** to assess
an isolated APK. Pass a directory containing only the APK, not `.apk` directly
to `--target`. Normal APK scans use the standard sandbox, which includes JADX;
the two images below are only needed for this controlled A/B experiment.

## Build controlled images

`containers/Dockerfile.android-jadx` extends a common, JADX-free sandbox.
The cross-platform JADX 1.5.7
distribution is SHA-256 pinned; the image installs a headless system JRE and only
the CLI launcher, library, and license notices (no GUI launcher).
The checksum was computed from the upstream GitHub release ZIP, not from a
separately signed publisher checksum.

Resolve your chosen sandbox to an immutable digest or local image ID **once**:

```bash
docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
BASE=$(docker image inspect ghcr.io/usestrix/strix-sandbox:1.4.2 --format '{{.Id}}')
docker build -f containers/Dockerfile.android-jadx --target android-baseline \
  --build-arg SANDBOX_IMAGE="$BASE" -t strix-sandbox:android-baseline .
docker build -f containers/Dockerfile.android-jadx --target android-jadx \
  --build-arg SANDBOX_IMAGE="$BASE" -t strix-sandbox:android-jadx .
```

Use a frozen sandbox from before JADX was bundled, such as the older published
1.4.2 image above. A fresh build of the current `containers/Dockerfile` already
contains JADX and cannot serve as the no-JADX control; the driver's baseline
probe rejects it. Do not compare an older published baseline with a treatment
built from new Kali layers. The JRE and its APT dependencies are part of the
treatment; record package/version differences if investigating a small performance
delta. Never upgrade the baseline separately.

## Run

Configure Strix normally (`~/.strix/cli-config.json` or `STRIX_LLM` and
`LLM_API_KEY`). Use a new output directory, preferably under ignored `.benchmarks/`.
Confirm that the provider key is still valid and that the Docker VM has enough
free RAM for Strix services plus a JVM (heap **and** native memory). A small VM
already running other applications may kill JADX even with a modest heap cap;
do not silently stop those applications or change VM settings for the benchmark.
The script is a thin CLI driver, not a separate security assessment engine:

```bash
uv run python benchmarks/android-jadx/run_ab.py \
  --apk ~/workspace/android-testing/vulnerable-android-apks/allsafe.apk \
  --output .benchmarks/android-jadx-plan --dry-run

# Pilot: two quick scans, nominal maximum $6 total.
uv run python benchmarks/android-jadx/run_ab.py \
  --apk ~/workspace/android-testing/vulnerable-android-apks/allsafe.apk \
  --output .benchmarks/android-jadx-pilot --repeats 1 --max-budget 3

# Comparison: three trials per arm, nominal maximum $30 total.
uv run python benchmarks/android-jadx/run_ab.py \
  --apk ~/workspace/android-testing/vulnerable-android-apks/allsafe.apk \
  --output .benchmarks/android-jadx-comparison --repeats 3 --max-budget 5
```

Run long scans in the background. Concurrent in-flight requests can overshoot
nominal budget caps slightly; these numbers are not provider billing guarantees.
The script verifies shared image layers, absent baseline JADX, treatment version,
and identical input hashes; then pins image IDs and alternates AB/BA/AB. Each
trial has a new input copy, cwd, run state, and private config copy. It disables
telemetry and external MCP connections. It does not change your saved config.
The original APK, sibling APKs, source/solutions, and experiment results are not
included in the target directory. Config copies contain credentials: do not share
them, logs, or raw artifacts without reviewing/redacting them first.

Both arms load `android_static` and receive identical `instructions.md`. Only B
preloads `jadx`; A shadows its discovery metadata/body with an unavailable-tool
notice, preventing the full bundled usage guide from being loaded indirectly.
This measures **tool plus usage guidance**, not tool installation in isolation.
Scope restrictions are agent instructions, not a network-enforcement boundary.
Inspect traces for unauthorized installation, external target contacts, or answer
leakage and invalidate noncompliant trials.

For memory-constrained manifest triage, JADX 1.5.7 supports `--no-src
--disable-plugins dex-input` with a fresh output directory. `--no-src` alone
still loads DEX classes and can exhaust heap before writing resources. This
fallback deliberately sacrifices code coverage; it is not a full decompile.

## Evaluate afterward

`experiment.json` records ordering, hashes, image IDs/layers, CLI commands,
wall time, exit codes, full LLM usage, and raw finding counts. Per-trial logs and
the usual `strix_runs/*` reports/traces remain in each trial directory.

- Manually validate and deduplicate findings by root cause before comparing arms.
  Raw reported counts are **not** validated performance scores.
- Evaluate coverage against a separately held Allsafe answer set only afterward;
  keep it outside all scanning targets/context. Record false positives, confidence,
  and statically supported versus runtime-unverified candidates separately.
- Compare coverage, validated findings, false positives, tokens, wall time, cost,
  and validated findings per dollar. Review variability across repeated trials.
- Inspect decompilation logs, exit status, memory/disk use, missed components,
  budget/turn exhaustion, and missing artifacts manually. The driver does not
  automatically collect sandbox resource peaks or classify every decompiler error.
- Exit `0` and even `status: completed` do not prove complete coverage. A stopped,
  near-budget, turn-limited, undecodable, or failed trial is incomplete, not clean.
- No device/backend exploitation is performed. Report this as APK static security
  research, not full Android penetration testing.

If results suggest an improvement, a third arm with JADX installed but its full
usage skill shadowed can separate tool availability from dedicated guidance.
