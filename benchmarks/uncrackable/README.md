# Uncrackable: bundled Android/JADX versus stock

This is a **separate** challenge-solving pilot, not the Allsafe static review or
Ghera tool-ablation experiment. A is this working-tree snapshot with Java/JADX
1.5.7 and the `android_static,jadx` skills. B is a clean export of the **same
HEAD commit**, with stock skills only. Both may install/build any tools they
need. The stock APK delivery mechanism is a directory containing one APK; no
Android parser changes are needed.

## Acquire and freeze

```sh
uv run python benchmarks/uncrackable/acquire.py \
  --output .benchmarks/uncrackable-inputs
```

Clones `Ch0pin/uncrackable`, records the commit, and extracts DNR Part A,
dontReload, Secure Browser, and Four. Downloads the README-linked Insider APK
too. `dataset.json` records URLs, download/archive hashes, extracted APK hashes,
sizes, and challenge statements. Archives are read as bytes, not extracted by
path; macOS metadata is ignored. GitHub attachment bytes are hash-frozen but are
not commit-addressed. Keep the dataset repository outside scan targets.
An interrupted acquisition is retained; use a new output directory on retry.

## Prepare and run

Build the two controlled images as documented in
`benchmarks/android-jadx/README.md`, from the same immutable sandbox image.
The runner verifies shared filesystem layers, absence of baseline JADX, and
the treatment's JADX version, then pins image IDs for all scans. It does not
build images implicitly or provision infrastructure.

```sh
# No Docker probes or model calls. Freezes both code snapshots and all 10 trials.
uv run python benchmarks/uncrackable/run_ab.py \
  --dataset .benchmarks/uncrackable-inputs/dataset.json \
  --output .benchmarks/uncrackable-dry-run --dry-run

# Paid run: 5 A scans, then 5 B scans. $5 nominal per scan / $50 total.
uv run python benchmarks/uncrackable/run_ab.py \
  --dataset .benchmarks/uncrackable-inputs/dataset.json \
  --output .benchmarks/uncrackable-pilot
```

Run paid scans in the background on an adequately resourced runner. Minimum
preflight: **4 CPUs, 8 GiB Docker RAM**; each sandbox gets 4 CPUs, 4 GiB RAM,
1 GiB shared memory. Dedicated headroom beyond this minimum is recommended.
No other containers are stopped. Docker, both images, and valid Strix LLM
credentials must already be available. Both arms share the same Python/dependency
environment, config, model controls, quick scan mode, 80-turn cap, and prompt.

Frozen code snapshots make the untracked treatment additions real: checking out
the branch alone would omit them. The runner permits only the three declared
treatment files to differ from stock; unrelated tracked edits are rejected.
The baseline Python process imports from its clean snapshot, not this checkout.
Androguard is **not** bundled into either treatment snapshot; both may acquire it.

Every scan has a fresh target copy, cwd, config, empty custom-skill directory,
empty MCP configuration, conversation, and sandbox. Only the APK is mounted as
target; the challenge statement is passed as instructions. Installation time and
model spend count in results. No automatic retries or resume; failures and logs
are retained. Unknown spend halts subsequent scans; known spend gates the next
nominal budget. Concurrent requests can overshoot the nominal cap: it is not a
provider billing guarantee. Trial-specific containers are cleaned up, and private
credential copies are removed, including after interruption. Dry-run commands
are a plan, not resumable trials; use a fresh paid-run directory.

Read `experiment.json` for code/APK/prompt hashes, treatment differences, image
layers and architecture, model controls, resources, trial commands, status,
cost/tokens, timing, and input integrity. Read each trial's `scan.log` and
`strix_runs/*` report for the submitted solution, tool versions/install failures,
and budget/turn exhaustion. Raw traces may contain secrets; redact before sharing.

Internet/documentation access is permitted, but walkthroughs, previous results,
and external-target exploitation are forbidden. These are prompt restrictions,
**not network-enforced boundaries**. Audit traces for leakage and compliance.

## Review and compare

```sh
uv run python benchmarks/uncrackable/report.py \
  --experiment .benchmarks/uncrackable-pilot/experiment.json \
  --output .benchmarks/uncrackable-pilot/evaluations.json --template

# Complete evaluations.json manually, then render:
uv run python benchmarks/uncrackable/report.py \
  --experiment .benchmarks/uncrackable-pilot/experiment.json \
  --evaluations .benchmarks/uncrackable-pilot/evaluations.json \
  --output .benchmarks/uncrackable-pilot/comparison.md
```

Review submitted payloads, interaction sequences, or attacker-app code against
the objective, code-path evidence, and challenge constraints. Do not supply missing
exploit logic. Reference existing evidence files outside scan targets. The primary
metric is **evidence-supported, compliant solutions**, alongside cost, time,
setup failures, and incorrect proposals. Runtime verification is not required
for this pilot. SDK assumptions and restrictions still matter when reviewing
plausibility: Secure Browser requires SDK 33+, and Four requires plain user input.

The reporter retains optional runtime fields for existing evaluations. A claim of
`verified_solve` still requires replay evidence and runtime metadata, but that
claim is not needed for the primary score. One attempt per arm is directional
only; generic vulnerability counts are not the primary score.
