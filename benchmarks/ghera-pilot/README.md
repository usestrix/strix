# Ghera eight-arm feasibility pilot

Two case pairs from Ghera commit `ea1dbe234e4d3433161a3b85e96648913a36e83c`:

- `Crypto/ConstantKey-ForgeryAttack-Lean`: fixed AES password-reset token key vs
  a per-process `SecureRandom`-generated key.
- `Permission/WeakPermission-UnauthorizedAccess-Lean`: a sensitive provider
  protected by a normal custom permission vs a signature custom permission.

Each vulnerable and secure APK gets an independent assessment in eight arms:
`empty`, `J`, `P`, `A`, `JP`, `JA`, `PA`, `JPA` (JADX, Apktool, Androguard).
That is 32 trials, one repetition, $3 nominal model cap per trial and $96 total.
Concurrent in-flight model requests can slightly overshoot nominal per-trial caps.
Known spend is checked before every new trial; unknown spend halts the matrix.

## Isolation and controls

- Same Strix source revision, model controls, tool-reference context and resource
  caps. Every runtime image shares the exact common baseline, including Java.
- JADX 1.5.7, Apktool 3.0.3, GitHub Androguard 5 revision
  `581f7a3251545a97f66ee92b674dd810ee380a00` and its existing pinned wheels.
- Image IDs are frozen before model calls. All eight presence/absence combinations
  are probed. Offline tool smoke requires decoded manifest and app-owned sources
  or smali for all four APKs before any model trial.
- Neutral asset/trial names. Only one `target/input.apk` is mounted. Dataset
  labels, benchmark README, evaluator source, other APKs, and smoke outputs are
  never supplied to the agent. Embedded names still create residual label leakage.
- Fixed seeded randomization within APK blocks; fresh cwd/config/run state for
  every trial. No automatic trial retries or cross-arm artifacts.
- At most two children per trial; orchestrator only, one analysis child and at
  most one independent static validation/reporting child.
- Analysis containers use an experiment-owned internal Docker network. Host
  model calls remain online. No external target contacts, installs, scanner
  heuristics, APK execution, device/emulator, native-code analysis or rebuilding.
- No per-trial wall limit, 16 GiB/8 CPU sandbox caps. Interrupted trials remain
  incomplete, never clean. The runner leaves retrieval time before the existing
  EC2 four-hour auto-stop. Only experiment-labeled containers are cleaned up.

The first pilot attempts used a four-minute wall limit. The operator subsequently
requested its removal and fresh reruns of interrupted trials. `continue_remote.py`
lets an already-running CLI finish naturally while its old matrix parent is
suspended, then replaces only that parent. `--prior-experiment` accounts for every
old attempt's spend, preserves successful cells, retries wall-interrupted cells
first, and runs remaining cells with `Popen.wait(timeout=None)`. Original artifacts
are retained; this policy change should be disclosed when comparing runtimes.

## Local acquisition and tests

```bash
python benchmarks/ghera-pilot/acquire.py --output .benchmarks/NEW/dataset
uv run pytest tests/test_ghera_pilot.py
```

The acquisition directory contains `inputs/`, `dataset.json`, and evaluator-only
README/source files. Use raw pinned Bitbucket URLs rather than anonymous API
directory traversal, which has a low rate limit. Prebuilt APKs are used unchanged;
no legacy Android SDK build is needed on the ARM64 EC2 host.

`build_images.py`, `smoke.py`, `run_matrix.py`, and `run-remote.sh` are standalone
experiment helpers. They do not change the default Strix sandbox or engine.
Stage only `inputs/` and experiment code on the host; keep evaluator sources off
the analysis host. Supply a temporary config with the approved model credentials,
never print them or include config copies in result archives.

## Evaluation after retrieval

Score the intended root cause separately from other findings. For every arm:

1. Does each vulnerable APK have an evidence-correct report for the intended flaw?
2. Does its secure counterpart avoid falsely reporting that same flaw?
3. Does each pair satisfy both conditions (paired discrimination)?

Review original class/method or manifest evidence and counterevidence. Manifest
permission declarations must be tied to provider sensitive operations. A static
byte array allocation is not a hardcoded key if `<clinit>` fills it randomly.
Do not infer vulnerabilities from labels. Review other findings separately; a
secure counterpart is a negative control for the intended flaw, not a guarantee
that the entire app is vulnerability-free.

Also report failures/incomplete coverage, trace compliance, model cost, wall time
and reconstruction errors. `completed` and raw finding counts are not validated
scores. With only two pairs and one repeat, marginal effects and interactions are
descriptive feasibility evidence, not statistically reliable efficacy rankings.
