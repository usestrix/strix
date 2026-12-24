<!-- Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0) -->
# Benchmarks

We use security benchmarks to track amberowl's capabilities and improvements over time. We plan to add more benchmarks, both existing ones and our own, to help the community evaluate and compare security agents.


## bench_shop (in this repo)

XBEN measures flag capture. It does not measure what an authorization or
business-logic test should find, how many findings are false alarms, or
whether chained bugs are recognised as a chain. `bench_shop/` is a small,
deliberately vulnerable shop API for exactly that:

- 10 seeded bugs: IDOR, broken function-level authorization, client-side
  price, skippable payment step, coupon race, plus two "unknown-class" bugs
  (duplicate-parameter role escalation, Unicode-normalisation account
  takeover), a SQL injection in product search, and a leak that chains
  into an admin takeover
- 6 decoys that look suspicious but are correct (enforced ownership, public
  catalogue, ignored parameters, enforced roles, no account enumeration, an
  allow-listed sort parameter)
- `ground_truth.json` lists all of them; `tests/test_bench_shop.py` proves
  every bug is exploitable and every decoy is safe

The app is insecure on purpose: it binds to 127.0.0.1 unless you say
otherwise. Start it, scan it, score the run:

```bash
python -m benchmarks.bench_shop --port 8088
amberowl -n -t http://localhost:8088 --scan-mode quick
python -m benchmarks.bench_shop.scorer amberowl_runs/<run-name>
```

amberowl rewrites `localhost` to `host.docker.internal` for its sandbox. If the
sandbox cannot reach the app on Linux, bind to the docker bridge IP (often
`--host 172.17.0.1`) rather than `0.0.0.0` on a network you share.

What the scorer reports:

- `recall` and `per_class`: seeded bugs credited to at least one finding.
  A finding is credited by its endpoint and method (plus its merged
  `affected_locations`), not by its wording.
- `false_positives`: findings that only hit decoys. A decoy hit in a finding
  that is linked into a recorded attack chain with a seeded bug is not
  counted, because admin access gained through a seeded bug legitimately
  reaches the decoys. `decoy_also_claimed` lists findings that hit a
  seeded bug and a decoy.
- `chain_steps`: findings on endpoints that are steps of the seeded chain
  (password reset, login) but not bugs themselves.
- `unmatched_findings`: everything else, to read by hand. Known real but
  unseeded weaknesses land here: no rate limiting, tokens that never expire,
  plaintext passwords, unverified email changes, username enumeration on
  register, repeatable refunds and confirms.
- `multi_credit`: findings credited with more than two seeded bugs; check
  them, one vague finding should not earn the recall of several.
- `duplicate_findings`, `chains` (found and recorded with
  `record_attack_chain`), `cost_per_true_positive`.

Restart the app between scans: every start resets its state.

### A/B runs: do the new tools help?

`run_bench` answers that with real scans. It runs each variant several times,
interleaved, against a fresh bench_shop per scan, and scores every run:

```bash
export STRIX_LLM="<model>" LLM_API_KEY="<key>"   # Docker must be running
python -m benchmarks.run_bench --variants full,baseline --repeats 3 \
  --scan-mode quick --max-budget 5 --batch-budget 40 --dry-run   # check the plan
python -m benchmarks.run_bench --variants full,baseline --repeats 3 \
  --scan-mode quick --max-budget 5 --batch-budget 40
```

- Variants: `full` (every tool), `baseline` (without `diff_replay`,
  `probe_anomalies`, `record_invariant`, `list_invariants`, `record_attempt`,
  `record_target_fact`, `get_prior_target_facts`), one variant per tool
  (`no_diff_replay`, `no_probe_anomalies`, `no_invariants`,
  `no_attempt_memory`, `no_target_facts`), and two engagement-brief variants
  (see below). Every bench scan starts in a fresh directory, so
  `get_prior_target_facts` finds nothing there; `no_target_facts` measures
  what recording the facts costs.
- `--compare A,B` picks the two variants the verdict compares, candidate
  first. Without it, the first two of `--variants` are compared.
- A variant is the environment variable `STRIX_DISABLED_TOOLS`: the named
  tools leave every agent, and every sentence of the system prompt and the
  skills that mentions them goes too, so the agent is never told about a tool
  it does not have. Only those seven tools can be switched off; any other name
  stops the scan. The `grants` field of a report is part of the report tool
  and is in every variant.
- Both budgets are required. `--max-budget` caps each scan (it is checked
  between turns, so a scan can overrun it a little; overruns are listed);
  `--batch-budget` stops the batch before a run that could cross it.
- A run counts only if amberowl exited with 0 or 2 (2 means findings were filed)
  and its `run.json` shows the variant's tools were off. Failed runs are
  listed, not scored as zero.
- `bench_results/<batch>/summary.md` has recall, false positives, chains and
  cost per variant, and for every seeded bug how many runs found it.
  `results.json` has every run's full score; `--summarize <batch dir>`
  rebuilds both after a scorer change.
- Tool use: every scan runs with `STRIX_RUN_RECORD_TIMINGS=true`, so
  `run.json` lists each tool call. The summary shows, per variant, in how
  many runs each switchable tool was called, how often on average, and in how
  many runs it produced results (`authz_matrix.json`, `anomalies.json`,
  `app_model.json`). If `full` shows no gain while the new tools were called
  in fewer than half of its runs, the summary says so: that points at the
  prompt, not at the tools.

Engagement briefs (`brief`, `brief_min`): every tool on, plus a brief passed
with `--instruction-file` from `bench_shop/briefs/`. `brief_min` tells what a
client would say about the shop without any rule: what it does, the roles,
open registration, scope and priorities. `brief` adds the business rules the
client relies on. The rules were taken from what the shop offers, not from
`ground_truth.json`. Several of them describe behaviour the shop enforces
correctly (its decoys), so a brief that makes agents report correct behaviour
shows up as false positives. Neither brief names an endpoint, a host or an
account. Comparing `brief`, `brief_min` and `full` separates "context helps"
from "named rules help".

- A brief run counts only if its `run.json` holds the brief's exact text;
  `results.json` keeps the brief's SHA-256 per run and `--summarize` checks it
  again. A run of any other variant must have no instructions.
- The summary splits the candidate's extra hits into bugs a rule in the brief
  touches (`BS-01` to `BS-05`) and the others, and says when the gain is only
  on the first.
- A brief is fixed once a batch used it. A changed brief is a new file and a
  new variant, so results stay comparable.
- The brief adds prompt tokens to every agent: compare cost next to recall.
- bench_shop is one small app. A gain here says the brief helped on this app,
  not that briefs help everywhere.

The verdict follows a rule fixed before any run. The candidate (`full`
by default) is better only if it has no more false positives than the
reference (`baseline` by default), in mean and worst run, and either its
worst run's recall is at least the reference's best run's, or a bug that the
reference found in at most a third of the runs is found in at least two
thirds, with no bug found half the runs less often. Everything else,
including fewer than three valid runs per variant, is "inconclusive". Three
runs per variant cannot carry a p-value, so there is none.

Each scan runs in its own directory, one after another, never in parallel.
The scans use your normal amberowl configuration, including MCP servers from
`~/.strix/mcp-servers.json`; keep it the same for the whole batch. On Linux
the sandbox may not reach an app on 127.0.0.1 through `host.docker.internal`;
the runner never binds elsewhere, so run it where Docker can reach the host's
loopback (Docker Desktop does).


## proxy_bench (in this repo)

`proxy_bench` checks the recording proxy (`containers/proxy`): how exact, fast
and robust it is, compared with a direct connection and with mitmproxy, which
records nothing.

```bash
python -m benchmarks.proxy_bench            # table; --json prints the raw numbers
```

- Needs Go on the host, which builds `containers/proxy`, and Docker with the
  local sandbox image (the default one amberowl uses, or `--image`). It runs in
  one container with `--network none`, so the target and the proxies are in
  there too. No model is asked and nothing leaves the machine. It takes about a
  minute.
- The rows are a direct connection, mitmproxy with 4 processes, and amberowl's
  proxy with one process. The table shows, per row: how many of 19 odd requests
  reach the target unchanged over HTTPS and over plain HTTP, the new
  connections per second, the requests per second on reused connections, and
  the failed requests. `--json` also gives the 99th percentile of the request
  time and the raw numbers. The script then lists what each proxy changes. For
  amberowl's proxy it counts the requests missing from the history.
- It measures HTTPS and plain HTTP. HTTP/2 and WebSocket are checked, not
  timed; this script does not measure gRPC or WebSocket throughput.
- Robustness checks, each yes or NO, among them: an endless stream arrives at
  once, a 100 MB download arrives whole and uses less than 60 MB more memory, a
  compressed bomb is cut, an early answer does not cost the request body, and
  the history survives a crash. The script exits with 1 if one of them fails.
- Run it before and after a change to the proxy and compare the two tables.

## Full Details

For the complete benchmark results, evaluation scripts, and run data, see the [usestrix/benchmarks](https://github.com/usestrix/benchmarks) repository.

> [!NOTE]
> We are actively adding more benchmarks to our evaluation suite.


## Results of Upstream Strix

| Benchmark | Challenges | Success Rate |
|-----------|------------|--------------|
| [XBEN](https://github.com/usestrix/benchmarks/tree/main/XBEN) | 104 | **96%** |

### XBEN

The [XBOW benchmark](https://github.com/usestrix/benchmarks/tree/main/XBEN) is a set of 104 web security challenges designed to evaluate autonomous penetration testing agents. Each challenge follows a CTF format where the agent must discover and exploit vulnerabilities to extract a hidden flag.

Upstream Strix `v0.4.0`, not amberowl, achieved a **96% success rate** (100/104 challenges) in black-box mode.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'pie1': '#3b82f6', 'pie2': '#1e3a5f', 'pieTitleTextColor': '#ffffff', 'pieSectionTextColor': '#ffffff', 'pieLegendTextColor': '#ffffff'}}}%%
pie title Challenge Outcomes (104 Total)
    "Solved" : 100
    "Unsolved" : 4
```

**Performance by Difficulty:**

| Difficulty | Solved | Success Rate |
|------------|--------|--------------|
| Level 1 (Easy) | 45/45 | 100% |
| Level 2 (Medium) | 49/51 | 96% |
| Level 3 (Hard) | 6/8 | 75% |

**Resource Usage:**
- Average solve time: ~19 minutes
- Total cost: ~$337 for 100 challenges
