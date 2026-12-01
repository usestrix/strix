# Design: Claude Code agent backend (`STRIX_LLM=claude-code/<model>`)

| | |
|---|---|
| Status | Proposed. This is a design only; no code has been written. |
| Date | 2026-12-01 |
| Verified against | Strix `e458d8a7` (v1.8.0+), openai-agents 0.19.0, mcp 1.28.1, Claude Code CLI **2.1.331** (`claude --help`, binary string table, and five live probes; see Appendix A) |
| Scope | Run every Strix agent (the root and all sub-agents) on headless Claude Code (`claude -p --input-format stream-json --output-format stream-json`) instead of openai-agents `Runner` + LiteLLM. Every other provider keeps working unchanged. |
| Non-goals | Changing prompts, tools, the report format, the TUI or viewer protocol, or the Docker sandbox. Account and usage policy are out of scope: the user has Cyber Verification Program on their Claude Code account and accepts the trade-offs. |

---

## 0. Decision summary

1. **One long-lived `claude -p` process per Strix agent**, driven over stream-json on stdin/stdout. A *cycle* (one `Runner.run_streamed` today) becomes one `user` message on that process's stdin, read until its `result`. The process and its Claude Code session live as long as the Strix agent. Parked agents may be *hibernated* (process closed) and later restarted with `--resume <session_id>`.
2. **Strix tools reach the model as native tool calls through an in-process MCP server hosted over the stream-json control channel.** The MCP config is `{"type":"sdk"}`, and Claude Code sends each JSON-RPC message to Strix as a `control_request` with `subtype:"mcp_message"`. There is no separate server process, port or token. A tool call is executed by the *existing* `FunctionTool` objects (with all their wrappers), through `agents.tool.invoke_function_tool` with a real `ToolContext` built from the agent's existing context dict. Schemas are passed through byte-for-byte (verified: probe P4).
3. **Claude Code is stripped down to a model loop.** The flags are `--tools ""`, `--system-prompt-file <strix prompt>`, `--setting-sources ""`, `--strict-mcp-config --mcp-config <only strix>`, `--disable-slash-commands`, `--allowedTools mcp__strix` and `--permission-prompts none`, plus env switches. What remains in the request is measured (P4) and listed in §2.3.
4. **Lifecycle semantics are reproduced exactly with control-channel hooks.** A `PostToolUse` hook returning `{"continue": false}` ends the turn right after a successful `finish_scan` / `agent_finish` (or a parked `wait_*` in interactive mode). No extra model call is made (verified: P3). An `interrupt` control request implements `stream.cancel()` (verified: P2).
5. **The seam is the object returned by `Runner.run_streamed`.** A new `AgentEngine` interface wraps the single call site in `strix/core/execution.py:_run_cycle`. The Claude Code engine returns a `ClaudeCodeRunStream` that duck-types the parts of `RunResultStreaming` Strix actually uses: `stream_events()`, `cancel(mode=)`, `run_loop_exception`, `new_items`, `final_output` and `to_input_list()`. The coordinator, recovery loop, budgets, notifications, tools, reports, TUI and viewer stay as they are.
6. **Drive the CLI directly; do not adopt the Python `claude-agent-sdk`** (§11). Strix needs raw access to hidden flags, `rate_limit_event`, per-message usage, hook callbacks and exact MCP JSON-RPC. The protocol surface used is small, and it was verified live.
7. **Auxiliary single-shot LLM calls** (preflight, dedupe judge, action-approval judge) go through a new `ClaudeCodeOneShotModel` returned by `StrixProvider.get_model("claude-code/…")`. Their call sites stay unchanged.

```
                  Strix process (asyncio)                                   per agent
 ┌──────────────────────────────────────────────────────────────┐      ┌──────────────────────┐
 │ runner.run_strix_scan ── AgentCoordinator (unchanged)         │      │ claude -p            │
 │        │                                                      │stdin │  --input-format      │
 │ execution._run_cycle ──► AgentEngine.run_streamed(...)        │─────►│   stream-json        │
 │        │                   ├─ SdkEngine  (Runner, today)      │      │  --tools ""          │
 │        │                   └─ ClaudeCodeEngine                │◄─────│  --mcp-config sdk    │
 │        │                        ├─ ClaudeCodeProcess (proto)  │stdout│  --system-prompt-file│
 │        │                        ├─ StrixMcpBridge ──► FunctionTool.invoke (sandbox, Caido,
 │        │                        │                     reporting, graph, MCP, approvals…)   │
 │        │                        ├─ EventAdapter ──► event_sink (Go TUI)                    │
 │        │                        ├─ MirrorSession ──► .state/agents.db (viewer/resume)      │
 │        │                        └─ UsageMeter ──► ReportState (run.json llm_usage, budget) │
 └──────────────────────────────────────────────────────────────┘      └──────────────────────┘
```

---

## 1. Selection, model and effort mapping, auth, binary resolution

### 1.1 User-facing selection

```bash
export STRIX_LLM="claude-code/opus"            # alias: opus | sonnet | haiku | fable (root agent)
export STRIX_LLM="claude-code/claude-opus-5-5" # or a full model id
export STRIX_REASONING_EFFORT=high             # existing setting, mapped below
# optional per-role subagent overrides (falls back to STRIX_LLM / STRIX_REASONING_EFFORT)
export STRIX_SUBAGENT_LLM="claude-code/sonnet"
export STRIX_SUBAGENT_REASONING_EFFORT=medium
# optional
export STRIX_CLAUDE_CODE_BIN=/path/to/claude
export STRIX_CLAUDE_CODE_CONFIG_DIR=~/.claude-strix   # → CLAUDE_CONFIG_DIR (separate login/profile)
strix -n -t ./app --scan-mode quick --max-budget 10
```

`LLM_API_KEY`, `LLM_API_BASE`, `LLM_EXTRA_HEADERS` and `LLM_EXTRA_BODY` are ignored for this prefix, with a warning if set. No `strix auth login` step is needed: the backend uses Claude Code's own login.

### 1.2 New module `strix/config/claude_code.py`

This mirrors `strix/config/codex.py`, the precedent for a subscription-backed provider selected by prefix:

| Symbol | Behaviour |
|---|---|
| `PREFIX = "claude-code/"` | |
| `cli_model(name) -> str \| None` | The model token after the prefix, or `None`. It is the counterpart of `codex.subscription_model`. |
| `is_claude_code(name) -> bool` | |
| `effort_for(reasoning_effort) -> str` | `none`/`minimal`/`low` → `low`; `medium` → `medium`; `high` → `high`; `xhigh` → `xhigh`; `max` → `max`. `--effort` accepts `low, medium, high, xhigh, max` (help text, 2.1.331). The lossy `none`/`minimal` mapping is logged once. |
| `resolve_binary() -> Path` | The resolution order in §1.4. |
| `cli_version(bin) -> tuple[int,int,int]` | Parses `claude --version` → `"2.1.331 (Claude Code)"`. |
| `auth_status(bin, env) -> AuthStatus` | Runs `claude auth status --json`. Fields seen live: `loggedIn`, `authMethod` (`"claude.ai"`), `apiProvider` (`"firstParty"`), `subscriptionType`, `configDirectory`. The email/org fields are never logged. |
| `worker_env(settings) -> dict[str,str]` | The sanitised environment in §2.2. |
| `auth_mode(name)` | Returns `"claude_code"`. |

New settings class `ClaudeCodeSettings` in `strix/config/settings.py`, wired into `load_settings()` / `Settings`:

| Env | Default | Meaning |
|---|---|---|
| `STRIX_CLAUDE_CODE_BIN` | unset | Explicit binary path. |
| `STRIX_CLAUDE_CODE_CONFIG_DIR` | unset | Exported as `CLAUDE_CONFIG_DIR` for workers. This selects a dedicated login/profile. Unset means the user's normal Claude Code login. |
| `STRIX_CLAUDE_CODE_MAX_PROCESSES` | `12` | Live worker cap; parked agents beyond it are hibernated (§4.6). |
| `STRIX_CLAUDE_CODE_ON_RATE_LIMIT` | `wait` if interactive, `stop` if headless | §7.1. |
| `STRIX_CLAUDE_CODE_RATE_LIMIT_MAX_WAIT` | `19800` (5 h 30 m) | The longest `wait` will sleep before turning into `stop`. |
| `STRIX_CLAUDE_CODE_CACHE_TTL` | `1h` | Exported as `CLAUDE_CODE_PROMPT_CACHE_TTL` (`5m` or `1h`). |
| `STRIX_CLAUDE_CODE_AUTOCOMPACT` | `auto` | Passed to `--autocompact` (`auto` or ≥100k tokens). `STRIX_CONTEXT_AUTO_COMPACT=false` maps to `DISABLE_AUTO_COMPACT=1`. |
| `STRIX_CLAUDE_CODE_COST` | `list` | `list` records Claude Code's notional `total_cost_usd` (cost basis `"list"`, seen in `modelUsage`), and budgets apply to it. `zero` behaves like Codex: cost 0 and budgets disabled. |
| `STRIX_CLAUDE_CODE_ALLOW_API_KEY` | `false` | When false, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL` and `CLAUDE_CODE_USE_BEDROCK/VERTEX` are stripped from worker env, so a stray key cannot silently move billing off the subscription. |

### 1.3 Wiring points (file-level)

| File | Change |
|---|---|
| `strix/config/models.py` | `StrixProvider.get_model`: return `ClaudeCodeOneShotModel` for `claude-code/…` (§8.3). `configure_sdk_model_defaults`: return early, as it does for `chatgpt/` (`:713`). `uses_chat_completions_tool_schema` → `True` (so `apply_patch` becomes the `{"patch": string}` FunctionTool, `factory.py:310-345`). `supports_strict_tool_schemas` → `False`; this is already the case because the name contains `claude`, `:995-1004`. `model_supports_images` → `True`. `routes_through_litellm` → `False`. `resolve_api_type` is never consulted for this prefix. |
| `strix/core/runner.py:326` | Skip `configure_sdk_api_route` for `claude-code/` (as for `chatgpt/`). Select the engine (§8.2). Pass `chat_completions_tools=True`. |
| `strix/interface/environment.py:42-51` | A new branch before the generic check. It requires the binary (§1.4), version ≥ `MIN_CLI_VERSION = (2,1,331)` and `auth_status().loggedIn`, and prints `claude auth login` guidance otherwise. It does not require `LLM_API_KEY`. |
| `strix/interface/main.py:111-184` (`warm_up_llm`) | Skip the LiteLLM configuration and the "bare unknown name" rejection. `preflight_model_connection` (`scan_setup.py:103-172`) works unchanged through `ClaudeCodeOneShotModel`. |
| `strix/report/state.py:225` | `zero_cost = auth_mode == "subscription" or (auth_mode == "claude_code" and cost_mode == "zero")`. |
| `strix/interface/scan_setup.py:75,304,325`, `strix/interface/utils.py:276-287` | Show and record `auth_mode="claude_code"` (run record, telemetry, the "subscription" label in the stats panel). |
| `strix/llm/context_budget.py:20,51` | For `claude-code/`, take the window from the first `result.modelUsage[*].contextWindow` (1 000 000 for `claude-haiku-5-5` in P1). It is used only for warnings and for the `--autocompact` choice. |

**Model check.** The `system/init` message carries `model` (P1: `"claude-haiku-5-5"` for `--model haiku`). The engine fails the session with `ClaudeCodeConfigError` if `init.model` is neither the requested full id nor an id that starts with `claude-<alias>-`. This follows the reference worker (`x-router/runtime/claude.ts`, the `system/init` branch). The resolved id is recorded once in `run.json` as `llm.resolved_model`, and is used for pricing (§6.3).

### 1.4 Binary resolution

`claude` is not on `PATH` in this shell. Its location was found with the reference `resolveClaudeBin` order (`x-router/runtime/paths.ts:findBin/claudeDesktopBinDir`). Strix uses the same order:

1. `STRIX_CLAUDE_CODE_BIN`, if it is an executable file.
2. `shutil.which("claude")`.
3. `~/.local/bin/claude`, `/opt/homebrew/bin/claude`, `/usr/local/bin/claude`.
4. macOS only: `~/Library/Application Support/Claude/claude-code/<semver>/<build>/claude.app/Contents/MacOS/claude`. The newest semver directory wins. In this environment that is `…/claude-code/2.1.331/5cdc5c10ac5c/claude.app/Contents/MacOS/claude`.

Then run the version gate. Below the minimum is a hard error. A major version above the tested one gives a warning, and the contract test in §9 (WP2) should be re-run. `DISABLE_AUTOUPDATER=1` is set for workers so a scan never changes CLI version midway.

### 1.5 Auth

- **Default:** the user's existing Claude Code login (OAuth, keychain on macOS). Workers inherit it because `CLAUDE_CONFIG_DIR` is left untouched.
- **Profile:** `STRIX_CLAUDE_CODE_CONFIG_DIR` → `CLAUDE_CONFIG_DIR`. Use it for a dedicated account or profile (the reference worker uses this for isolated profiles: `claudeEnvironment` in `providers.ts`). It also gives the cleanest prompt context, because no user-level managed instructions are loaded (§2.3).
- **Never `--bare`.** Per `--help`, bare mode reads "strictly ANTHROPIC_API_KEY or apiKeyHelper … OAuth and keychain are never read".
- The preflight (`environment.py`) calls `claude auth status --json` and checks `loggedIn && apiProvider == "firstParty"`. Bedrock, Vertex and Foundry are allowed with a warning, but untested.

---

## 2. Context trimming: only Strix's prompt and Strix's tools reach the model

### 2.1 Worker argv (verified flags)

```text
<bin> -p
  --input-format stream-json --output-format stream-json --verbose
  --include-partial-messages                       # text deltas for the TUI
  --model <model> --effort <effort>
  --system-prompt-file <state>/claude-code/<agent_id>/system_prompt.md      # hidden flag, verified (P2)
  [--append-system-prompt-file <state>/claude-code/<agent_id>/system_tail.md]   # §5.3, optional
  --tools ""                                       # no built-in tools (Bash, Read, Agent, WebFetch, …)
  --setting-sources ""                             # no user/project/local settings, hooks, CLAUDE.md
  --strict-mcp-config --mcp-config '<only the strix sdk server, §3.1>'
  --disable-slash-commands                         # no skills/commands
  --allowedTools mcp__strix                        # pre-approve our tools
  --permission-prompts none                        # anything else that would prompt is denied
  --max-turns <max_turns>                          # hidden flag (listed in binary option table)
  [--max-budget-usd <scan limit>]                  # backstop only, stop policy (§4.4)
  --autocompact <auto|N>
  --settings '{"includeCoAuthoredBy":false,"includeGitInstructions":false}'
  (--session-id <uuid4> | --resume <session_id>)
```

`cwd` is `<run_dir>/.state/claude-code/` (empty, not a git repo, no `CLAUDE.md`). Claude Code stores transcripts per project directory, so this path must be stable for `--resume` to work.

**Verification.** In P1–P4, `system/init.tools` was exactly `["mcp__strix__exec_command", "mcp__strix__finish_scan", …]` with `mcp_servers=[{"name":"strix","status":"connected","source":"sdk"}]`. The captured request's `tools` array held only those tools.

### 2.2 Worker environment

| Var | Value | Why |
|---|---|---|
| `CLAUDE_CONFIG_DIR` | only if `STRIX_CLAUDE_CODE_CONFIG_DIR` is set | profile (§1.5) |
| `ENABLE_TOOL_SEARCH` | `false` | Tool schemas are always sent and never deferred behind a search tool. Every tool also carries `_meta["anthropic/alwaysLoad"]=true` (a key present in 2.1.331). |
| `MCP_TOOL_TIMEOUT` | `86400000` | Strix tools enforce their own deadlines (SDK `invoke_function_tool` timeouts, `wait_for_agents` ≤ its `timeout_seconds`, approvals 300 s). Budget/operator pause holds a tool result open (§4.4). |
| `MAX_MCP_OUTPUT_TOKENS` | `200000` | Strix already bounds outputs (`STRIX_TOOL_OUTPUT_MAX_BYTES`, 50 KiB default) and spills large output to the sandbox. Claude Code must never truncate or spill a second time to the host. Also sets `_meta["anthropic/maxResultSizeChars"]`. |
| `CLAUDE_CODE_PROMPT_CACHE_TTL` | `1h` | Explicit. P1 showed 1 h cache writes by default on this subscription. |
| `CLAUDE_CODE_DISABLE_AUTO_MEMORY`, `CLAUDE_CODE_DISABLE_CLAUDE_MDS`, `CLAUDE_CODE_DISABLE_ATTACHMENTS`, `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS` | `1` | Defence in depth, alongside `--setting-sources ""`. |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_AUTOUPDATER` | `1` | No surprise network traffic or version changes. |
| `CLAUDE_STREAM_IDLE_TIMEOUT_MS` | `LLM_STREAM_IDLE_TIMEOUT × 1000` | Maps Strix's stalled-stream guard (`_TurnGuardModel`) onto the CLI's watchdog (the env var exists in 2.1.331). |
| `CLAUDE_CODE_TMPDIR` | `<state>/claude-code/tmp` | Keeps worker temp data inside the run. |
| removed | `ANTHROPIC_*`, `CLAUDE_CODE_USE_*` (unless allowed), `LLM_API_KEY`, `OPENAI_*`, every Strix secret | Least privilege. The worker needs nothing from Strix's environment. |

### 2.3 What still reaches the model (measured, P4)

A local capture server via `ANTHROPIC_BASE_URL` recorded the exact request body. It answered 400, so no inference ran. With the flags above, the request is:

| Part | Content | Controllable? |
|---|---|---|
| `system[0]` | `x-anthropic-billing-header: cc_version=…; cc_entrypoint=sdk-cli;`. This is request metadata in a text block. | No |
| `system[1]` | `"You are a Claude agent, built on Anthropic's Claude Agent SDK."`, with `cache_control` 1h. This is the identity line that subscription auth requires. | No (about 15 tokens) |
| `system[2]` | **The Strix prompt, verbatim**, with `cache_control` 1h. | Yes |
| `tools` | **Only the Strix tools**, named `mcp__strix__<name>`, with `input_schema` identical to the MCP `inputSchema`. The `anyOf: [integer, null]` and `default: null` forms were preserved. | Yes |
| first user message | A `<system-reminder>` with account context: the signed-in user's email address. It comes from the OAuth account; the code path is `m1t()` → `oauthAccount.emailAddress`, and no flag or env var disables it in 2.1.331. | **No.** See §10 #2 |
| last message (`role: system`) | `# Environment …`: cwd, "Is a git repository", Platform, Shell, OS version, model name and cutoff, `<total_tokens>`, date. Under a profile with managed instructions it also included those lines. | Only partly (cwd, profile) |
| params | `thinking: {type: adaptive, display: updates}`, `output_config: {effort}`, `context_management: clear_thinking`, `max_tokens: 128000` | Effort only |

Consequences:
- The environment block reports the **orchestrator host** (`Platform: darwin`), not the Linux sandbox. The Claude Code render of the Strix prompt therefore adds one backend-gated line, a Jinja variable `llm_backend == "claude_code"` in `strix/agents/prompts/system_prompt.jinja`: *"The environment block describes the orchestrator host, not your sandbox. Every command, file and browser action runs in the Linux sandbox through your tools."*
- WP2's capture contract test (§9) pins this envelope, so a CLI update that injects new context fails CI loudly.

### 2.4 Prompt parity

On the SDK path, the model does not see `agent.instructions` alone. The SDK composes its default sandbox instructions, then `# Agent instructions\n\n<strix prompt>`, then the Shell and Filesystem capability text (SDK `runtime_agent_preparation.py:149-205`, `shell.py:15-25`). `ClaudeCodeEngine` builds the system prompt by calling **the same SDK preparation function** on the same `SandboxAgent` and bound capabilities, and writes the result to `system_prompt.md`. Every `<cache_point>` marker is removed, as `_split_cached_prefix` does for non-cache-point routes (`config/models.py:393-411`). WP6 tests require byte-equality with what the SDK path would send.

---

## 3. Tool bridge

### 3.1 Transport: SDK-hosted MCP over the control channel (verified, P1–P3)

```json
--mcp-config {"mcpServers":{"strix":{"type":"sdk","name":"strix",
               "timeout":86400000,"alwaysLoad":true,"disableAutoBackground":true}}}
```

- The CLI sends `{"type":"control_request","request_id":R,"request":{"subtype":"mcp_message","server_name":"strix","message":<JSON-RPC>}}`.
- Strix answers `{"type":"control_response","response":{"subtype":"success","request_id":R,"response":{"mcp_response":<JSON-RPC reply>}}}`.
- Order observed: `initialize` → `notifications/initialized` → `tools/list` → `system/init` → `tools/call` per tool use. On `tools/call`, `params._meta["claudecode/toolUseId"]` is the Anthropic `tool_use.id`, so Strix knows the call id exactly.
- `alwaysLoad`, `disableAutoBackground` and `timeout` are fields of the `sdk` server schema in the 2.1.331 binary. `disableAutoBackground` stops the CLI from moving a long call (such as `wait_for_agents`) to a background task. These three keys are **not yet verified live** (open risk R3). If any is rejected, the fallbacks are `ENABLE_TOOL_SEARCH=false` and `MCP_TOOL_TIMEOUT`, which were verified.

**Why not stdio or HTTP MCP?** The tools need the live run context: the coordinator, sandbox session, Caido client, MCP registry and the agent's context dict. All of that lives in the Strix process. A stdio server would be another process that needs IPC back; a loopback HTTP server needs a port, a per-agent auth token and lifecycle management. The SDK transport is in-process, scoped to one worker, and needs no listener. **Fallback, kept behind the same `StrixMcpBridge` interface:** a loopback Streamable-HTTP server (`127.0.0.1:0`, `Authorization: Bearer <per-agent random>`, `--mcp-config {"type":"http",…}`), used only if the SDK transport regresses.

### 3.2 `strix/llm/claude_code/tool_bridge.py`

```python
class StrixMcpBridge:
    def __init__(self, *, agent: SandboxAgent, context: dict, tools: Sequence[FunctionTool],
                 cycle: CycleState, mirror: MirrorSession, notices: NoticeQueue): ...
    async def handle(self, message: dict) -> dict | None   # JSON-RPC in → JSON-RPC out
```

**Materialising tools** (new `strix/agents/factory.py:materialize_agent_tools(agent, sandbox_session)`; tests already do the same thing in `tests/test_agent_factory_shell.py:41-44`):
1. `agent.tools` are the 45 function tools (46 interactive) that `build_strix_agent` has already wrapped, inner to outer: coerce → strictness → bounded. `call_mcp` has `guard_function_tool`.
2. For each capability in `agent.capabilities` (`Filesystem`, `Shell`): `c = cap.clone(); c.bind(sandbox_session); tools += c.tools()`. `configure_tools` applies the Strix wrappers: `_wrap_exec_command`, `_wrap_write_stdin`, `_wrap_apply_patch`, `view_image` bounding, approvals.
3. **The sandbox must be ready first.** `DeferredSandboxSession.supports_pty()` is False until start, and without it `write_stdin` is missing (`runtime/deferred_session.py:128-129`). The CLI also waits at most about 5 s for `alwaysLoad` servers before building turn 1. The engine therefore awaits sandbox readiness **before** spawning the worker, not inside `tools/list`.
4. `select_tools` and `register_agent_tools` (strix-pro) apply unchanged, because they act inside `build_strix_agent`.

**`tools/list`.** For every tool where `is_enabled` is true:
```json
{"name": t.name, "description": t.description, "inputSchema": t.params_json_schema,
 "_meta": {"anthropic/alwaysLoad": true, "anthropic/maxResultSizeChars": <bytes cap>}}
```
The schemas are exactly what Strix sends to Claude today via LiteLLM: non-strict, because the model name contains `claude`, and in chat-completions form. Measured for a whitebox root: 45 function tools ≈ 108 k chars of schema and description, plus 4 sandbox tools. Tool names must match `^[a-zA-Z0-9_-]{1,64}$`, and all Strix names do. Ordering follows `agent.tools` order, so the tool block is a stable cache prefix (§5.3).

**`tools/call`.** Each call runs as its own `asyncio.Task`, so the protocol reader never blocks: `wait_for_agents` can block for minutes, and approvals for 300 s.
1. `call_id = params._meta["claudecode/toolUseId"]`. `raw = json.dumps(params.arguments)`. Unknown tool name: return `isError: true` with the SDK's `tool_not_found` text. This is parity with `tool_not_found_behavior="return_error_to_model"` (`runner.py:480`).
2. Per-turn cap: if this is call number N > `LLM_MAX_TOOL_CALLS_PER_TURN` for the same assistant `message.id`, return an error text. This is parity with `TurnToolCallLimiter`.
3. If `cycle.aborting` is set (budget stop, immediate cancel), return `"[stopped] …"` and do not execute.
4. Build `ToolContext(context=agent_ctx, tool_name=name, tool_call_id=call_id, tool_arguments=raw, turn_input=await mirror.turn_input())`. `turn_input` is required by `create_agent(inherit_context=True)` (`agents_graph/tools.py:576`).
5. Record the tool-timing start (`hooks.on_tool_start` equivalent, only when `STRIX_RUN_RECORD_TIMINGS` is set).
6. **Execute with `await agents.tool.invoke_function_tool(function_tool=t, context=tool_ctx, arguments=raw)`**. This keeps SDK timeouts and the SDK's error-to-text conversion (SDK `tool.py:2025-2100`, `:589-603`). Approvals (`check_action`), output bounding with sandbox spill (`bound_and_store` → `/workspace/.tool-output/<id>.txt`), argument coercion and registration reminders are all inside the wrappers and run unchanged.
7. Convert the output to MCP `content`:
   - `str` → `[{"type":"text","text":s}]`
   - `ToolOutputImage(image_url="data:<mime>;base64,<b64>")` → `{"type":"image","data":b64,"mimeType":mime}`. P2 verified that an image block reaches the model as a base64 `image` source.
   - `call_mcp` dict or list (`{"type":"text"}`, `{"type":"image","image_url":…}`) → the same mapping, element by element.
   - any other value → `str(value)`. This is parity: the SDK `str()`s non-typed outputs (SDK `items.py:895-945`).
   - `isError` is always `false`. The SDK hands errors back as text, and the model sees the same text.
8. **Session items added during the call.** `wait_for_user` (message arrived) and `consume_pending` add mailbox items to the agent's session, and on the SDK path they reach the model only through session replay (`wait_for_user/tool.py:79-91`). The bridge records what `MirrorSession.add_items` received while this call ran (via a contextvar). Unless the tool already returned those items (`wait_for_agents` does), it appends them as extra text blocks in the same `[Message from …]` format (`core/agents.py:625-643`). This is how a mid-turn message reaches a Claude Code model without breaking the turn.
9. **Notices** (turn, soft-turn and budget warnings; §4.4) are appended as a final text block of the *last* tool result before the next model call.
10. **Lifecycle detection.** `factory._lifecycle_tool_completed(name, output)`, or in interactive mode `_wait_tool_parked`, sets `cycle.stop_after_tools = True`. Both helpers are reused and must be made public.
11. Emit the synthetic `tool_call_output_item` event, append `function_call_output` to the mirror, and record the tool timing.
12. **Pause gate.** If `coordinator.operator_paused`, or the pause policy is at its limit (the same predicates as `ReportUsageHooks._pause_if_*`), park with `coordinator.park_for_budget` and **hold this reply** until `wait_for_budget_resume`. Claude Code cannot start its next model call until the result is returned, so this is exactly "park before the next LLM call".

**Lifecycle stop.** At `initialize` the process registers hooks:
```json
{"subtype":"initialize","hooks":{"PostToolUse":[{"matcher":"mcp__strix__.*","hookCallbackIds":["strix_post"]}],
                                 "PreCompact":[{"matcher":"*","hookCallbackIds":["strix_precompact"]}],
                                 "PostCompact":[{"matcher":"*","hookCallbackIds":["strix_postcompact"]}]}}
```
For `strix_post`, the engine answers `{"continue": false, "stopReason": "strix lifecycle"}` when `cycle.stop_after_tools` is set and no other call of the current batch is still in flight. Otherwise it answers `{}`. In P3 this ended the turn with `result.stop_reason="tool_use"` and no further model request: exact parity with `tool_use_behavior=_finish_tool_use_behavior` (`factory.py:648-667`).

### 3.3 Tool inventory and special cases

| Tool(s) | Notes for the bridge |
|---|---|
| `exec_command`, `write_stdin`, `view_image`, `apply_patch` | These are capability tools (§3.2 step 2). `apply_patch` is a FunctionTool `{"patch": string}` because `chat_completions_tools=True`. They are bound to the same `sandbox_session`. |
| Caido proxy ×6 | `caido_client` (possibly a `CaidoBootstrapHandle`) comes from the context dict. No change. |
| `create_vulnerability_report`, …, `list_reports`, `get_report` | The dedupe judge's LLM call goes through `ClaudeCodeOneShotModel` (§8.3). |
| `create_note`, …, `create_todo`, …, coverage, threat model, `register_test_object`, `think`, `load_skill` | Plain function tools. `load_skill` only returns text, so tools and instructions never change mid-run. |
| `create_agent`, `send_message_to_agent`, `view_agent_graph`, `stop_agent`, `wait_for_agents`, `agent_finish`, `finish_scan`, `wait_for_user` | §4. `wait_for_agents` uses `context[LLM_TURN_KEY]`, which the engine maintains (§4.3). |
| `list_mcps`, `search_mcp_tools`, `get_mcp_tool_schema`, `describe_mcp`, `call_mcp` | User MCP connections stay in Strix's `McpRegistry`. Claude Code never sees them directly; `--strict-mcp-config` stops it loading the user's own `~/.claude` MCP servers. |
| `web_search`, `web_get_contents` | Strix HTTP tools (Exa/Perplexity). Claude Code's own WebSearch/WebFetch are off (`--tools ""`). |
| Pro-registered tools | They arrive through `register_agent_tools` and are bridged generically. |

---

## 4. Agent loop and the multi-agent graph

### 4.1 Mapping

| Strix concept (today) | Claude Code engine |
|---|---|
| `SandboxAgent` built by `build_strix_agent` / `make_child_factory` | Unchanged. The engine reads `.tools`, `.capabilities`, `.name`, and the SDK-composed instructions. |
| SQLite `Session` per agent (`agents.db`) | `MirrorSession`, a subclass of `_PooledConnectionSession` (`core/sessions.py:27`). It stays the durable transcript for the viewer, the TUI's resume history, `parent_history`, resume fallback and recovery messages. Claude Code's own transcript is the model's context. |
| One cycle = `Runner.run_streamed(...)` | Send one `user` message, then read stdout until `result`, or until a hook ends the turn (`continue:false`) or an interrupt does. |
| SDK in-run model calls | Claude Code's agent loop: model call, `tool_use`, bridge, `tool_result`, model call, and so on. |
| `run_agent_loop`, `_run_until_lifecycle`, `_run_cycle` recovery/retry | **Unchanged.** They only see the engine's stream object. |
| `AgentCoordinator` (statuses, mailbox, wake, budget flags, snapshots) | **Unchanged.** |

### 4.2 Cycle input

`_seed_and_prepare_first_input` already seeds the opening input into the session and passes `[]` (`execution.py:224-232`). Mailbox items (`consume_pending`) and recovery nudges (`_append_tool_required_message`) are likewise written into the session. The engine therefore always builds the cycle's user message from the mirror:

- `MirrorSession` keeps a delivery watermark: the highest `agent_messages.id` delivered to Claude Code. It is stored in a side table, `claude_code_delivery(session_id, delivered_id)`, in the same `agents.db`.
- At cycle start: `pending = items with id > watermark and role == "user"` (plus any non-empty `input_data`, for callers that pass it directly). They are joined into **one** `{"type":"user","message":{"role":"user","content":[{"type":"text","text":…}, …]}}`, one text block per item, keeping the exact strings Strix writes today. The watermark is then advanced. Items that a tool call already delivered (§3.2 step 8) are marked delivered at that moment.
- Turn-start notices (§4.4) are prepended to that user message, because there is no preceding tool result.
- An empty `pending` at cycle start (a pure auto-resume) sends the same `"Waiting timeout reached. Resuming execution."` text the coordinator already enqueues. It is never an empty message.

### 4.3 Output, stop and recovery

- **Assistant text** → a `MessageOutputItem` in `stream.new_items`, so `_said_to_user` (`execution.py:974-979`) works, plus a mirror item and a TUI event (§6).
- **`tool_use` blocks** → a `ToolCallItem`, a mirror `function_call`, and a TUI event. `context[LLM_TURN_KEY]` is incremented once per **distinct assistant `message.id`**. P2 showed several `assistant` stdout messages carrying the same API response's usage, one per content block, so de-duplication by `message.id` is required.
- **`result`**:
  - `subtype == "success"` → the cycle ends normally. `_run_until_lifecycle` reads the coordinator status: a lifecycle tool set it to `completed`/`waiting`; plain text leaves it `running`, and the recovery nudge goes into the session and is delivered next cycle. This is the same behaviour as today.
  - `subtype == "error_max_turns"` → `MaxTurnsExceeded` → status `stopped` (`execution.py:920`).
  - `subtype == "error_max_budget_usd"` → `BudgetExceededError`.
  - `stop_reason == "refusal"` → `ProviderRefusalError` → `failed`, and the parent is notified (`execution.py:913-919`).
  - `is_error` together with `api_error_status` → §7.
- `stream.to_input_list()` returns the mirror items. Because the mirror is written incrementally, salvage (`_salvage_stream_to_session`) becomes a no-op for this engine.

### 4.4 Budgets, turns, warnings (the `ReportUsageHooks` replacement)

`ReportUsageHooks` relies on SDK callbacks (`on_llm_start`, `on_llm_end`, `on_tool_start`, `on_tool_end`). A new `strix/llm/claude_code/usage.py:UsageMeter` reuses its logic. The pure functions are factored out of `core/hooks.py` so both engines share them: `_crossed_stage`, the warning texts, `_wrapup_directive`, and the bands/reserve constants.

| SDK hook behaviour | Claude Code equivalent |
|---|---|
| `on_llm_end` → `record_sdk_usage` | On each **new assistant `message.id`**: build `agents.usage.Usage` with `requests=1`, `input_tokens = input + cache_creation + cache_read`, `input_tokens_details.cached_tokens = cache_read`, `output_tokens`, and `output_tokens_details.reasoning_tokens` (from `result.usage.output_tokens_details.thinking_tokens`; reconciled at the result). Then call `report_state.record_sdk_usage(agent_id, agent_name, model=resolved_model, usage)`. |
| cost | Per message: `estimate = usage × price(resolved_model)`, priced from LiteLLM `model_cost`, then from `STRIX_LLM_*_COST_PER_MTOK`, then from rates calibrated on the previous `result.modelUsage[m].costUSD / tokens`. Call `record_observed_llm_cost(estimate)`. **At each `result`, reconcile:** `record_observed_llm_cost(total_cost_usd − last_total − estimates_since_last)`. `total_cost_usd` is cumulative per session (P2: 0.00048 → 0.00061 → 0.00067), so only the delta is used. Cost is exact at turn boundaries and estimated within a turn. |
| `on_llm_end` budget stop / reserve (stop policy) | After recording, if `cost ≥ limit` (or a non-root agent is at ≥ 90 %): set `cycle.aborting`, send `interrupt`, and raise `BudgetExceededError` / `SubagentBudgetReservedError` (interactive: `BudgetPausedError`) from `stream_events()`. The `_run_cycle` handlers (`execution.py:840-858`) then do exactly what they do today. |
| `on_llm_start` pause (pause policy / operator pause) | At cycle start, before writing the user message, and in the bridge before each tool reply (§3.2 step 12). Both points come right before Claude Code's next model call. A model call already streaming finishes and is paid, as today. |
| `on_llm_start` turn / soft-turn / budget warnings | Computed at the same moments. Turn count = distinct assistant messages in this cycle + 1, which matches `context.usage.requests + 1`. Delivered as a tool-result tail (§3.2 step 9) or as a user-message prefix (§4.2). Texts are identical, so the TUI's hide-list prefixes (`live_view.py:450-471`) still match. |
| `on_tool_start` / `on_tool_end` timings | In the bridge (§3.2 steps 5 and 11). |
| `max_turns` | `--max-turns <max_turns>` per query, a hidden flag present in 2.1.331. The engine also counts and interrupts at `max_turns + 1` as a backstop, in case the flag is not honoured. |
| `--max-budget-usd` | Passed only under the stop policy, as a per-process backstop equal to the scan limit (a session can never legitimately exceed it). Strix's scan-wide meter remains authoritative. |

### 4.5 Multi-agent graph

- **Spawning.** `create_agent` → `ctx["spawn_child_agent"]` → `execution.spawn_child_agent` → `_start_child_runner` → `run_agent_loop`. All unchanged. The child's `_run_cycle` calls the engine, which spawns a **new Claude Code process for the child** with the child's prompt file and tool list (`agent_finish` instead of `finish_scan`). The child context is the existing shallow copy (`execution.py:1180-1186`); the engine reference travels in it (§8.2).
- **Inherited context.** `parent_history = ctx.turn_input` (the mirror items) is rendered into the child's first user message by `child_initial_input` (`core/inputs.py:342-378`). This is unchanged. Images are already scrubbed there.
- **Message passing.** Messages go through the coordinator's mailbox, as today. A non-interactive agent reads its mailbox between cycles or inside `wait_for_agents`, which blocks inside the tool, so the Claude Code process simply waits on the tool result. An interactive agent is woken by `send()` → `stream.cancel(mode=…)` (§4.7).
- **Termination.** A child's `agent_finish` claims its parent notice, sends its report, sets `completed`, and the PostToolUse hook stops the turn. The child loop returns, `_notify_parent_on_exit` is the backstop, and the engine closes the child process (non-interactive), or keeps it for a resumable interactive child. The root's `finish_scan` works the same way. The runner's `finally` (`runner.py:756-776`) cancels descendants, and the engine's close hook kills every worker (§7.5).
- **Concurrency.** Strix's asyncio loop drives N workers. Each has one stdout reader task, one stderr drain task, a stdin writer lock, and one task per in-flight tool call. Claude Code's own sub-agent tool (`Agent`) is not available (`--tools ""`), so Strix's graph is the only multi-agent mechanism. MCP calls from one assistant message were dispatched **serially** in P2, which matches Strix's default `STRIX_PARALLEL_TOOL_CALLS=false`.

### 4.6 Process lifecycle, hibernation, resumption

- **Session registry** `<state>/claude_code.json`: `{agent_id: {session_id, model, resolved_model, config_dir, cwd, cli_version, created_at, hibernated}}`, written atomically like `agents.json`. Each agent gets `--session-id <uuid4>` on first spawn.
- **Hibernation.** When an agent parks (`waiting` / `budget_paused` / `stalled`) and either the live worker count exceeds `STRIX_CLAUDE_CODE_MAX_PROCESSES` or it has been parked for more than 10 minutes, the engine closes stdin, waits for exit, and marks it `hibernated`. On wake it respawns with `--resume <session_id>` and the same cwd and config dir. If the gap is under an hour, the 1 h cache TTL keeps the prefix warm. The `system/init` check requires `session_id` to equal the requested id; on a mismatch the reference worker raises `resume-unavailable`.
- **`strix --resume <run>`.** The runner restores the coordinator (`runner.py:376-418`), and `agents.db` exists because the mirror wrote it. `respawn_subagents` and the root loop start agents through the engine, which resumes each from the registry. A new `--instruction` is injected into the root's mailbox as today (`runner.py:675-689`) and delivered by §4.2.
- **Resume fallback.** If `--resume` fails (missing transcript, another machine, a different `CLAUDE_CONFIG_DIR`), start a new session. Its first user message is a reconstruction of the mirror: a `<conversation-checkpoint>` summary (Strix's compaction template, `llm/compaction.py:96-143`, through `ClaudeCodeOneShotModel`) plus the last `STRIX_CONTEXT_KEEP_TOKENS` of items rendered as text. This is lossy and logged as such.
- `--no-session-persistence` is never used for workers. It is used for one-shot calls.

### 4.7 `stream.cancel(mode=…)` (coordinator interrupts and stops)

| Mode (caller) | Implementation |
|---|---|
| `"immediate"` (`send` to an interactive agent, `core/agents.py:477-483`) | Set `cycle.aborting`, send `{"type":"control_request","request_id":…,"request":{"subtype":"interrupt"}}`, and cancel in-flight bridge tool tasks (same as the SDK's immediate cancel). P2: the CLI answered `{"still_queued":[]}`, wrote `"[Request interrupted by user]"` into its transcript, and emitted a `result`. The session stays usable. |
| `"after_turn"` (`request_stop`, or `send` while an approval is pending) | Set `cycle.stop_after_tools`. If a tool batch is in flight, the PostToolUse hook returns `continue:false` after it. If the model is streaming: if it ends in `tool_use`, run those tools, then stop; if it ends in text, the `result` ends the cycle. |

---

## 5. Context management, compaction, prompt caching

### 5.1 Compaction: Claude Code autocompact, with Strix's summary policy

Strix's `maybe_compact` rewrites the SQLite session that the SDK replays (`llm/compaction.py:340-366`). With Claude Code the model's context is the CLI's transcript, so:
- `_compact_session`, `enforce_image_budget` and `_with_image_scrub` are **skipped** for this engine (`execution.py:786-796`, `:148-164`). The engine declares `supports_strix_compaction = False`.
- **Claude Code autocompact is primary.** It runs *inside* a long turn. Today Strix compacts only between cycles or after an overflow error, and a non-interactive root cycle can span the whole scan, so this improves continuity. It is set with `--autocompact <auto|N>`, or `DISABLE_AUTO_COMPACT=1` when `STRIX_CONTEXT_AUTO_COMPACT=false`.
- **Strix's security-focused summary instructions are injected through the `PreCompact` hook.** In 2.1.331 the hook input has `custom_instructions`, and the compaction path reads `newCustomInstructions` from hook output. The engine returns the Strix template text (`compaction.py:96-143`) there. The exact output shape is to be verified in WP6 (open risk R4). If it does not take effect, Claude Code's default summary is used; this is listed as a parity gap.
- The `PostCompact` hook gives `compact_summary`. The mirror appends a `{"role":"user","content":"<conversation-checkpoint>…"}` item, so the viewer and TUI show the same checkpoint marker as today. `system/compact_boundary` (`pre_tokens`, `post_tokens`) is logged and shown as a TUI notice.
- Context overflow is handled by Claude Code's reactive compaction. A hard failure arrives as an `is_error` result and goes to the existing transient-retry path once; after that the cycle fails. `is_context_overflow` is not consulted for this engine.

### 5.2 Images

`STRIX_MAX_CONTEXT_IMAGES` (keep the newest 3 images) cannot be enforced, because Strix cannot edit Claude Code's history. Images stay until the next compaction (gap #4). Mitigation: the bridge records the number of image blocks per agent, and above the budget it appends a one-line note asking the agent to prefer `snapshot -i`. Screenshots are already size-bounded by the SDK `view_image` (≤ 10 MB) and by agent-browser defaults.

### 5.3 Prompt caching and stable prefix

Observed (P1, P4):
- The CLI puts `cache_control {ttl: 1h}` on the identity block and on the Strix system block.
- It adds rolling breakpoints on messages.
- Turn 2 read 1203 cached tokens and wrote 111.
- Anthropic's prefix order is tools → system → messages.

Rules that keep the prefix stable:
1. **Tools.** The order and schemas are deterministic per agent kind. All children share one tool block; the root differs only in `finish_scan`.
2. **System.** It is rendered once per agent and passed via file. `--system-prompt-snapshot` stays at its default `on`, which freezes the prompt for the session (including resumes until compaction). The MCP roster is mutated on status changes (`runner.py:534-545`), but it only changes the prompt of agents built later, as today.
3. **Sibling sharing.** Today `<cache_point>` puts a breakpoint after the skills every agent loads, so siblings with different requested skills share that prefix (`prompt.py:130-150`). With Claude Code the whole prompt is one block. **Option (WP6, measured before enabling):** split at `<cache_point>`. The head goes in `--system-prompt-file`, the tail in `--append-system-prompt-file`. This assumes the CLI emits the appended text as its own block with its own `cache_control`, as it does for the identity block (open risk R5). Without the split, siblings with different skills cache separately. That affects cost and latency only, not quality.
4. **Never put volatile data in the system prompt.** The current time and budget state go in messages or tool tails (§4.4).
5. **Keeping the session alive.** One process per agent across all cycles (stdin stays open between cycles). There is no spawn per step, and the CLI's in-memory state and cache keys stay hot.

---

## 6. Events, TUI/headless, run.json, vulnerabilities/SARIF

### 6.1 Live events (`strix/llm/claude_code/events.py`)

The only consumer of `event_sink(agent_id, event)` is the Go TUI bridge (`interface/tui/runtime.py:234,261-270` → `live_view.ingest_sdk_event`). Headless passes no sink (`interface/cli.py:220-230`). The adapter emits real openai-agents item types, so `isinstance` checks keep working:

| Claude Code stdout | Synthetic event (attributes the TUI reads) |
|---|---|
| `stream_event` / `content_block_delta` / `text_delta` (top-level, `parent_tool_use_id == null`) | `RawResponsesStreamEvent(type="raw_response_event", data=ResponseTextDeltaEvent(type="response.output_text.delta", delta=…))` (`live_view.py:234-238`) |
| `assistant` text block | `RunItemStreamEvent(name="message_output_created", item=MessageOutputItem(raw_item=ResponseOutputMessage(content=[ResponseOutputText(text)])))` (`:436-438`). Already-streamed text is de-duplicated with the reference `consumeStreamed` logic (`x-router/runtime/claude.ts`). |
| `assistant` `tool_use` | `RunItemStreamEvent(name="tool_called", item=ToolCallItem(raw_item=ResponseFunctionToolCall(call_id=tool_use.id, name=<bare name>, arguments=json.dumps(input))))` (`:413-423`) |
| bridge reply (not the stdout echo) | `RunItemStreamEvent(name="tool_output", item=ToolCallOutputItem(raw_item={"type":"function_call_output","call_id":…,"output":…}, output=<original Python output, e.g. ToolOutputImage>))` (`:426-433,507-534`) |
| `thinking` blocks | Dropped. The TUI ignores reasoning, and in P2 the display was empty with `thinking.display="updates"`. |
| `rate_limit_event`, `system/compact_boundary`, `system/status` | Engine-level notices through `status_sink` and the log (§7.1). |

The `mcp__strix__` prefix is stripped everywhere Strix records a tool name, so the TUI's MCP attribution (`live_view.py:31-46`), run-record `tool_calls[]`, and lifecycle checks all see bare names.

### 6.2 Durable transcript (viewer, TUI resume)

`MirrorSession` writes SDK input-format items: `{"role":"user"|"assistant",…}`, `{"type":"function_call",call_id,name,arguments}`, and `{"type":"function_call_output",call_id,output}`. `output` is text, or a list with `input_image` for images. These are the shapes `TuiLiveView.hydrate_from_run_dir` parses (`live_view.py:240-293`), which the viewer reuses (`viewer/transcript.py:43-55`). `agents.json` is unchanged (coordinator).

### 6.3 run.json and request log

- `llm_usage` comes from `record_sdk_usage` and `record_observed_llm_cost` (§4.4). `requests > 0` after the first assistant message clears headless "Starting up…" (`interface/utils.py:319-368`). Per-agent entries, cost and tokens appear in the same format.
- New optional run-record block `llm.claude_code = {cli_version, resolved_model, cost_basis: "list"|"zero", rate_limits: <last snapshot>, sessions: {agent_id: session_id}}`. It is written via `ReportState`, and consumers ignore unknown keys.
- `llm_requests[]`, only when `STRIX_RUN_RECORD_TIMINGS` is set: one `LlmRequestEvent` per assistant message, with `route="claude-code"`, `provider="anthropic"`, `model=resolved_model`, TTFT from `stream_event message_start` → first delta, tokens, and the estimated cost. It is emitted through `request_log.register_sink` sinks (`llm/request_log.py:79-121`).
- **`vulnerabilities/*.md`, `vulnerabilities.json`, `findings.sarif`, `penetration_test_report.md` are unchanged.** They are written by the reporting and finish tools running in the Strix process (`report/state.py:858-898`), and none of those writers depends on the backend.

---

## 7. Failure modes

| Failure | Detection | Handling |
|---|---|---|
| **Rate limit: warning** | `rate_limit_event.rate_limit_info.status == "allowed_warning"` or utilization ≥ 0.9. P1 shape: `{status, resetsAt, rateLimitType: "five_hour"\|"seven_day"\|…, utilization, overageStatus, isUsingOverage, unifiedWindows{…}}` | Record a snapshot in run.json and show a TUI/headless notice. Parsing follows `claudeRateWindow` in the reference. |
| **Rate limit: rejected** | `status == "rejected"`, or a `result` with `is_error` and `api_error_status == 429` | Raise `ClaudeCodeRateLimitError(resets_at, window)`. `ON_RATE_LIMIT=stop`: the runner's `except RateLimitError` branch (`runner.py:731-743`) is extended to this type, which gives exit reason `rate_limited`, status stopped and a resume hint. `wait`, when `resetsAt − now ≤ MAX_WAIT` and the window is not weekly: call `coordinator.pause_budget()`-style parking with a timer, so every agent parks before its next model call (bridge gate plus cycle start). Show a countdown, auto-resume at `resetsAt + 30 s`, and replay the failed turn through the transient path. Weekly windows always stop. |
| **Overloaded / 5xx / network** | `is_error` result with `api_error_status` 5xx/529, or no status | Map to the existing transient branch (`_is_transient_model_error`, 5 retries, backoff 2–90 s). The retry re-sends the cycle's pending input only if the CLI never acknowledged it. Claude Code already retries internally (`--fallback-model` is available but not used by default). |
| **Refusal** | `result.stop_reason == "refusal"`; `safety_stops > 0` | `ProviderRefusalError` → `failed` and parent notified, as today. The account's CVP status should make this rare; counts go to run.json. |
| **CLI crash / EOF without `result`** | Reader sees EOF; process return code; stderr tail (ring buffer, 64 KiB) | Raise `ClaudeCodeProcessError` (counted as transient). Respawn with `--resume <session_id>`. The CLI repairs dangling `tool_use` without results. Tool results that finished in Strix after the crash are delivered in the next user message as `[Recovered tool results] …`. After the retry budget is spent: crashed or failed, and the parent is notified. |
| **Protocol violation** (unparseable line, missing `init`, wrong model or session id) | Reader | `ClaudeCodeProtocolError`, not transient. The agent fails with a clear message that includes the CLI version. |
| **Tool timeouts** | SDK `invoke_function_tool` timeouts; per-tool internal deadlines | Unchanged, and reported to the model as text. Claude Code's MCP timeout is raised to 24 h, so it never fires first. If it does (misconfiguration), the CLI returns an MCP timeout error, and Strix logs it with the call id. |
| **Ctrl-C / cancellation** | `CancelledError` / `KeyboardInterrupt` in the runner (`runner.py:744-749`) | Workers are started with `start_new_session=True`, so the terminal's SIGINT does not hit them directly. Engine `aclose()` runs from the runner's `finally`: interrupt → close stdin → wait 3 s → SIGTERM the process group → wait 2 s → SIGKILL. An `atexit` and signal handler kills any registered worker PIDs. Hibernated sessions stay resumable. |
| **Docker sandbox lifecycle** | Unchanged (`session_manager.create_or_reuse` / `cleanup`) | Workers never touch Docker, and the engine is closed **before** `session_manager.cleanup` in the runner's `finally`. Sandbox-gone errors during teardown are tolerated as today (`_teardown_sandbox_errors`), because they surface as tool text. |
| **Auth expiry mid-scan** | `is_error` result with 401, or an `auth_status` change | Not transient: stop the scan resumably with `exit_reason="auth_expired"` and print `claude auth login`. |
| **Huge stdout lines** | Base64 images echoed in `user`/`tool_result` lines | `asyncio` `StreamReader` limit of 64 MiB, the same as the probes. |

---

## 8. What stays untouched, and the seam

### 8.1 Untouched

The OpenAI, LiteLLM, OpenRouter, Vercel, Bedrock, Vertex, Ollama and Codex routes stay as they are: `StrixProvider` routing, `_TurnGuardModel`, `RequestLoggingModel`, LiteLLM callbacks and cost capture, `configure_sdk_*`, `context_budget`, Strix compaction, the image-budget machinery, and the SDK `Runner`. Also untouched:
- tool definitions and wrappers
- `AgentCoordinator`
- the `run_agent_loop` / `_run_until_lifecycle` control flow
- `report/*` writers
- the Go TUI protocol, the viewer, and the cloud CLI

`openai-agents` remains a dependency: tool types, `ToolContext`, `invoke_function_tool`, `Usage` and sandbox capabilities are reused. LiteLLM remains a dependency too, for pricing lookups and other providers.

### 8.2 Seam: `strix/core/engine.py`

```python
class RunStream(Protocol):              # subset of RunResultStreaming Strix uses
    run_loop_exception: BaseException | None
    new_items: list[RunItem]
    final_output: Any
    def stream_events(self) -> AsyncIterator[Any]: ...
    def cancel(self, mode: Literal["immediate", "after_turn"] = "immediate") -> None: ...
    def to_input_list(self) -> list[TResponseInputItem]: ...

class AgentEngine(Protocol):
    name: str
    supports_strix_compaction: bool     # gates _compact_session / enforce_image_budget / image scrub
    def open_session(self, agent_id: str, db_path: Path) -> Session: ...
    def run_streamed(self, agent: SandboxAgent, *, input: Any, run_config: RunConfig,
                     context: dict[str, Any], max_turns: int, session: Session | None,
                     hooks: RunHooks[dict[str, Any]] | None) -> RunStream: ...
    async def release(self, agent_id: str) -> None: ...   # agent loop ended
    async def aclose(self) -> None: ...                   # scan teardown

class SdkEngine:  # today's behaviour, verbatim
    def run_streamed(...): return Runner.run_streamed(agent, input=input, run_config=run_config,
                         context=context, max_turns=max_turns, session=session, hooks=hooks)
```

Edits:
- **`strix/core/execution.py`**
  - `_run_cycle:799` `Runner.run_streamed(...)` → `engine.run_streamed(...)`, with `engine = context.get(ENGINE_KEY) or SDK_ENGINE`.
  - Gate lines `786-796` and `_with_image_scrub` on `engine.supports_strix_compaction`.
  - `_start_child_runner:1176` and `runner.py:649` → `engine.open_session` (the SDK engine returns `open_agent_session`).
  - Call `engine.release(agent_id)` in `run_agent_loop`'s `finally`.
  - The except branches are unchanged; the engine raises the same exception types.
- **`strix/core/runner.py`**
  - Build the engine: `ClaudeCodeEngine(settings, resolved_model, run_dir, sandbox_bundle, hooks_like=UsageMeter(...))` if `claude_code.is_claude_code(resolved_model)`, else `SdkEngine()`.
  - Put it in `context[ENGINE_KEY]`, which children inherit through the dict copy.
  - Extend the `except RateLimitError` clause to `ClaudeCodeRateLimitError`.
  - Call `await engine.aclose()` in `finally`, before `session_manager.cleanup`.
- **`strix/core/hooks.py`**: move the pure warning and budget logic into module functions that `ReportUsageHooks` and `UsageMeter` share. There is no behaviour change for the SDK path.
- **`strix/agents/factory.py`**:
  - add `materialize_agent_tools()`
  - make `_lifecycle_tool_completed` / `_wait_tool_parked` public (keep aliases)
  - add `render_sdk_instructions(agent, sandbox_session)`, which calls the SDK preparation function (§2.4)

### 8.3 `ClaudeCodeOneShotModel` (auxiliary calls)

`StrixProvider.get_model("claude-code/…")` returns a `Model` whose `get_response(system_instructions, input, …)` runs:

`claude -p --output-format json --tools "" --system-prompt-file <tmp> --max-turns 1 --no-session-persistence --setting-sources "" --strict-mcp-config --mcp-config '{"mcpServers":{}}' --model … --effort …`

The input items are rendered as plain text. The `result` is parsed into a `ModelResponse` with `Usage`. `stream_response` yields a single completed event, like `_NonStreamingModel` (`config/models.py:171-247`). This serves:
- `preflight_model_connection` (`scan_setup.py:114-159`)
- the dedupe judge (`report/dedupe.py:53-65,387`), which records usage as `agent_id="dedupe"`
- the action-approval judge (`core/action_approvals.py:126-180`)
- the resume-fallback summariser (§4.6)

All of these call sites pass `output_schema=None` and no tools.

---

## 9. Implementation plan: work packages

Shared test infrastructure (part of WP2) has two pieces:
- **`tests/fixtures/fake_claude.py`**: an executable Python script that implements the stream-json protocol against a scenario JSON (`FAKE_CLAUDE_SCENARIO`). It emits `system/init`, `assistant` messages with `tool_use`, issues `control_request mcp_message`/`hook_callback` to Strix, asserts the replies, and emits `rate_limit_event`, `result` variants and crashes. Tests point `STRIX_CLAUDE_CODE_BIN` at it, so there is no network and no account.
- **Live contract tests** (`@pytest.mark.claude_code_live`, skipped unless a CLI is resolvable and logged in):
  - (a) the **capture test**: `ANTHROPIC_BASE_URL` → local 400 server, so nothing is spent. It asserts the request envelope of §2.3: tool set, system blocks, no unknown injected messages.
  - (b) a **Haiku probe** (≈ $0.001) asserting P1–P3 behaviour.

Every WP ends with `make check-all` (ruff, mypy, bandit) and `uv run pytest`.

| WP | Content | Files | Tests | Depends on |
|---|---|---|---|---|
| **1 Selection & config** | Prefix parsing, settings, effort map, binary resolution, version gate, auth status, env sanitising, `auth_mode` plumbing, environment validation, preflight routing | new `strix/config/claude_code.py`; `strix/config/settings.py`, `strix/config/models.py` (predicates and early returns), `strix/interface/environment.py`, `strix/interface/main.py`, `strix/interface/scan_setup.py`, `strix/interface/utils.py`, `strix/report/state.py`, `strix/llm/context_budget.py` | `tests/test_claude_code_config.py`: prefix and alias parsing; effort table; resolution order with a fake `$HOME`, `PATH` and a macOS bundle tree (newest semver wins); version parse and gate; env strips `ANTHROPIC_*` unless allowed; `validate_environment` messages. Extend `test_models.py` for the predicates (strict=False, chat-completions=True, images=True, not LiteLLM). | — |
| **2 Protocol client** | `ClaudeCodeProcess` (spawn with argv/env/cwd; reader, stderr drain, writer lock; control request/response correlation; `initialize` with hooks; `interrupt`; graceful shutdown escalation; process group); typed message parsing (`init`, `assistant`, `user`, `stream_event`, `result`, `rate_limit_event`, `control_*`, `system/*`) | new `strix/llm/claude_code/{__init__,process,protocol,errors}.py`, `tests/fixtures/fake_claude.py` | `tests/test_claude_code_process.py`: handshake and model/session checks; concurrent control requests; interrupt round trip; EOF without result → `ClaudeCodeProcessError`; malformed line → protocol error; 32 MiB line; SIGTERM/SIGKILL escalation leaves no child (psutil-free check through `os.waitpid`); argv golden test for §2.1. Live: capture contract test plus Haiku probe. | — |
| **3 Tool bridge** | JSON-RPC handler (`initialize`, `tools/list`, `tools/call`, `ping`, notifications); `materialize_agent_tools`; ToolContext and `invoke_function_tool`; output conversion; inline delivery; notices; lifecycle detection; pause gate; per-turn cap | new `strix/llm/claude_code/tool_bridge.py`; `strix/agents/factory.py` (materialise, public lifecycle helpers) | `tests/test_claude_code_tool_bridge.py`: **schema exactness**: for root, child, interactive, `proxy=False`, `coverage_tools=False`, pro-registered extra tool, `tools/list` equals `params_json_schema` / description of `build_strix_agent(..., strict_tool_schemas=False, chat_completions_tools=True)` plus capability tools. Also: call id from `_meta`; approvals block text passes through (with `ActionApprovalGuard` in auto mode); `bound_and_store` spill path used for oversized output; `ToolOutputImage` → MCP image; `call_mcp` list; non-str → `str()`; unknown tool → `isError`; `wait_for_user` message appended inline, `wait_for_agents` not duplicated; pause gate holds the reply until `resume_budget()`. | WP2 types only |
| **4 Engine, run stream, events, mirror, usage** | `ClaudeCodeEngine`, `ClaudeCodeRunStream`, `EventAdapter`, `MirrorSession` (+ delivery table), `UsageMeter`; seam `strix/core/engine.py`; edits in `execution.py`, `runner.py`, `hooks.py` | new `strix/core/engine.py`, `strix/llm/claude_code/{engine,run_stream,events,mirror,usage}.py`; edits as in §8.2 | `tests/test_claude_code_engine.py` (fake CLI scenarios): finish → `completed` and no further request; text-only → recovery nudge delivered as the next user message; `error_max_turns` → `stopped`; stop-policy budget crossing mid-turn → interrupt + `BudgetExceededError` + `trigger_budget_stop`; sub-agent reserve; pause policy parks and resumes; immediate vs after-turn cancel; usage de-dup by `message.id`; cost reconciliation with cumulative `total_cost_usd`. `tests/test_claude_code_events.py`: feed adapter output into `TuiLiveView.ingest_sdk_event`, then assert transcript bubbles and tool cards; write the mirror, then `hydrate_from_run_dir`, and assert the same transcript. `test_execution.py`: the SDK engine still passes unchanged (regression). | 2, 3 |
| **5 Graph, hibernation, resume** | Per-child workers; session registry; hibernation and process cap; `--resume`; resume fallback reconstruction; `strix --resume` path | `strix/llm/claude_code/{engine,registry}.py`; `runner.py` resume branch | `tests/test_claude_code_graph.py`: root `create_agent` → child process spawned with the child prompt and `agent_finish`; child report reaches the parent's `wait_for_agents`; `stop_agent` → after-turn stop; process cap hibernates a parked agent and resumes with `--resume <sid>`; runner resume restores sessions from `claude_code.json`; resume-unavailable → fallback seeded with a checkpoint. | 4 |
| **6 Prompt parity, caching, compaction** | SDK-composed instructions; `<cache_point>` stripping; optional head/tail split; backend-gated host note in `system_prompt.jinja`; PreCompact/PostCompact hooks; autocompact mapping | `strix/agents/factory.py` (`render_sdk_instructions`), `strix/agents/prompts/system_prompt.jinja`, `strix/llm/claude_code/engine.py` | Unit: the prompt file equals the SDK-path instructions (minus markers) for root, child, whitebox and diff-scoped; the host note appears only for this backend; the PreCompact reply carries the Strix template; PostCompact → mirror checkpoint item. Live (capture): system blocks match; split mode yields separate cached blocks (decides whether the split ships on). | 4 |
| **7 Failure handling** | Rate-limit wait/stop; transient mapping; refusal; crash respawn with recovered tool results; auth expiry; Ctrl-C/atexit cleanup | `strix/llm/claude_code/{engine,errors}.py`, `strix/core/runner.py` | Fake-CLI scenarios for each row of §7. `test_runner_rate_limit.py` and `test_runner_interrupt.py` extended for the new error type; no orphan PIDs after `CancelledError`. | 4 |
| **8 One-shot model** | `ClaudeCodeOneShotModel` for preflight, dedupe, approvals and the fallback summariser | `strix/llm/claude_code/oneshot.py`, `strix/config/models.py` | Fake CLI: `get_response` parses `result` → text + `Usage`; errors map to transient, auth or refusal; `preflight_model_connection` and `resolve_dedupe_model` paths with `claude-code/`. | 2 |
| **9 Docs & smoke** | `docs/llm-providers/claude-code.mdx`, README table entry, smoke script | docs only, `scripts/smoke_claude_code.sh` | The smoke procedure below. | all |

WP1, WP2 and WP3 can be built in parallel. WP8 needs only WP2.

### 9.1 End-to-end smoke test

The target is tiny and deliberately vulnerable: `tests/e2e/vulnapp/app.py`, 30 lines of Flask (`/ping?host=` → `subprocess.run(f"ping -c1 {host}", shell=True)`, `/user?id=` → f-string SQL against SQLite).

1. **Preconditions:** Docker running; `claude auth status --json` shows `loggedIn: true`; `STRIX_LLM=claude-code/sonnet`, `STRIX_REASONING_EFFORT=medium`.
2. **White-box:** `uv run strix -n -t ./tests/e2e/vulnapp --scan-mode quick --max-budget 3`.
3. **Black-box:**
   - start the app: `uv run --with flask python tests/e2e/vulnapp/app.py --port 5055`
   - run `uv run strix -n -t http://host.docker.internal:5055 --scan-mode quick --max-budget 3`
4. **Assertions:**
   - exit code `2`
   - `vulnerabilities.json` contains command injection (and, for whitebox, SQLi)
   - `findings.sarif` validates (`report/sarif.py` schema test helper)
   - `run.json`: `status` final, `llm_usage.requests > 0`, `llm_usage.cost > 0` (list basis), `llm.claude_code.cli_version == "2.1.331"`
   - `.state/agents.json` root `completed`
   - `.state/claude_code.json` has one session per agent
   - `ps -o pid,command | grep -c "claude -p"` is 0 after exit
   - the scan log contains no `Unknown tool` / protocol errors
5. **Interactive:** `strix -t ./tests/e2e/vulnapp`, then send a message mid-turn. The interrupt is delivered, the reply appears, and `wait_for_user` parks.
6. **Ctrl-C and resume:** press Ctrl-C during step 2, then `strix --resume <run>`. Agents resume with `--resume <sid>`, the findings count does not regress, and no duplicate reports appear.
7. **Rate-limit drill:** fake CLI only (`FAKE_CLAUDE_SCENARIO=rate_limited`), under both policies.
8. **Parity check:** run step 2 three times with `STRIX_LLM=claude-code/sonnet` and three times with `STRIX_LLM=anthropic/<same model>` (API key, if available). Compare findings recall, coverage entries, turns per agent and cost. Acceptance means equal recall on the two seeded bugs and no new failure classes.

---

## 10. Capabilities that cannot reach exact parity

| # | Gap | Impact | Best mitigation |
|---|---|---|---|
| 1 | The model sees tool names as `mcp__strix__<name>`; prompts say `finish_scan` etc. | Low. P1–P3: the model mapped bare names correctly every time. | Strip the prefix in all Strix-side records. Add one line to the backend-gated prompt note: "Your tools are exposed as `mcp__strix__<tool>`." |
| 2 | Claude Code injects an identity line, an account `<system-reminder>` (email) and a host `# Environment` message that cannot be disabled in 2.1.331 | Low tokens. The host platform (darwin) differs from the sandbox. The email stays within Anthropic's request to the same account. | A dedicated `CLAUDE_CONFIG_DIR` profile, a neutral cwd, the backend-gated host note, and the capture contract test to catch regressions. |
| 3 | Turn, budget and soft-limit warnings can be injected only at tool-result or turn-start boundaries, and they persist in the CLI's history (the SDK injected them per call) | Negligible. They fire at the same band crossings. | Same texts and the same TUI hide-prefixes. |
| 4 | `STRIX_MAX_CONTEXT_IMAGES` cannot evict old images from Claude Code's history | More input tokens on screenshot-heavy runs | Images drop at compaction. A bridge note nudges `snapshot -i`. |
| 5 | Strix compaction policy (`KEEP_TOKENS`, buffer, Strix summary template) is replaced by Claude Code autocompact | Summary quality could differ | Inject the Strix template via PreCompact `newCustomInstructions` (verify, R4). Mirror checkpoints keep the viewer unchanged. |
| 6 | Mid-turn cost is estimated; it is exact only at `result` | The budget can overshoot by about one model call (the same as today, where cost lands after the call) | Calibrated rates, plus `--max-budget-usd` as a backstop. |
| 7 | `STRIX_PARALLEL_TOOL_CALLS=true` cannot be guaranteed (MCP calls were serialised in P2) | Only users who opt in | Document it. Optionally set MCP `readOnlyHint` annotations for read-only tools, then measure. |
| 8 | `STRIX_FORCE_REQUIRED_TOOL_CHOICE`, `LLM_EXTRA_HEADERS/BODY`, `LLM_API_BASE`, `STRIX_API_TYPE` have no effect | Provider knobs only | Warn at startup. The recovery nudges already enforce tool use. |
| 9 | `STRIX_REASONING_EFFORT=none/minimal` map to `low` | Slightly more thinking | Log it. |
| 10 | Cost is Claude Code's notional list cost. The real constraint is the subscription window. | Budget semantics differ from billing | `STRIX_CLAUDE_CODE_COST=zero` gives Codex-like behaviour. Rate-limit handling (§7) covers the real ceiling. |
| 11 | Cross-sibling prompt-cache reuse depends on the head/tail split working (R5) | Cost and latency only | Ship the split only if the capture test shows separate cached blocks. |
| 12 | Resume works only on the same machine and config dir (the CLI transcript is local) | Cross-host resume is lossy | Fallback reconstruction from the mirror (§4.6). |
| 13 | `--system-prompt-snapshot on` freezes a resumed agent's prompt until compaction, so a Strix upgrade between resume points does not refresh it | Low | Pass `--system-prompt-snapshot off` on resume when the stored prompt hash differs (accepting one cache miss). |
| 14 | One OS process per live agent (Bun runtime) | Memory use on large graphs (not measured) | The process cap plus hibernation. Measure RSS in WP5 and tune the default. |

---

## 11. `claude-agent-sdk` (Python) vs driving the CLI directly

**Decision: drive the CLI directly.** The in-repo `strix/llm/claude_code/process.py` is estimated at about 600–800 lines, and the transport sits behind an interface so the SDK could be swapped in later.

| | Python `claude-agent-sdk` | Direct stream-json (chosen) |
|---|---|---|
| Install | Not installed here; a new dependency. Recent releases are reported to bundle a CLI build inside the wheel (to verify), which adds packaging weight to `strix.spec` (PyInstaller) and splits CLI versions between the user's login and the bundled one. | Uses the user's installed, logged-in CLI (§1.4). No new Python dependency. |
| Tool schemas | `@tool` / `create_sdk_mcp_server` derive schemas from Python callables. Exact passthrough needs a raw `mcp` `Server` instance and its in-memory transport. | The bridge returns `params_json_schema` verbatim; byte-equality was verified (P4). |
| Access to protocol details | Abstracted. Typed messages may lag the CLI, and fields Strix needs could be dropped or renamed: `rate_limit_event`, per-message usage, `modelUsage.costUSD`, `stream_event` deltas, `system/compact_boundary`, PreCompact `newCustomInstructions`, `get_context_usage`, and hidden flags (`--system-prompt-file`, `--max-turns`). | Strix parses exactly what it uses and passes unknown messages through to debug logs. |
| Concurrency model | Its own anyio task-group lifecycle per client, which has to be integrated with Strix's asyncio tasks, cancellation and coordinator wake events. | Plain asyncio subprocess and tasks that follow Strix's existing patterns (cancellation, `start_new_session`, process-group kill). |
| Testability | Needs the CLI or patching SDK internals. | The fake CLI script tests every path deterministically, offline. |
| Maintenance | The upstream library tracks the protocol for us. | Strix owns about 5 message types and 4 control subtypes. Every one was verified live (P1–P5), and they are pinned by contract tests and a version gate. |

---

## 12. Open risks

- **R1 Protocol stability.** The control channel (`mcp_message`, `hook_callback`, `interrupt`) and hidden flags (`--system-prompt-file`, `--max-turns`) are what the official SDKs use, but they are not a documented CLI contract. *Mitigation:* the version gate, `DISABLE_AUTOUPDATER`, live contract tests, and the HTTP MCP fallback.
- **R2 Subscription throughput.** A deep scan runs many concurrent agents against one account's 5 h and weekly windows. Expect `rate_limit_event` rejections on long scans. *Mitigation:* the wait policy, the process cap, and (future) a global "concurrent model turns" throttle implemented by holding tool replies in the bridge.
- **R3 Unverified `sdk` server keys** (`alwaysLoad`, `disableAutoBackground`, `timeout`). They are present in the 2.1.331 schema but untested live. Without `disableAutoBackground`, a long `wait_for_agents` could be auto-backgrounded by the CLI, which would break the turn semantics. *Verify in WP2.*
- **R4 PreCompact `newCustomInstructions`.** The output shape was inferred from the binary. If it is wrong, compaction uses Claude Code's generic summary (gap #5).
- **R5 `--append-system-prompt-file` block layout** decides whether sibling prompt caching survives (gap #11).
- **R6 Non-removable injected context** (gap #2). A future CLI could add more. The capture test is the tripwire.
- **R7 Mid-turn message semantics.** Strix delivers mid-turn messages inline in tool results (§3.2 step 8) rather than through the CLI's own queued-message mechanism. This was chosen for determinism; the alternative (writing a `user` message mid-turn) was not evaluated.
- **R8 Resource use.** N concurrent CLI processes (memory, file descriptors). This has not been measured.
- **R9 Pricing for new models.** LiteLLM may not know `claude-*-5-5` yet. Mid-turn estimates then depend on calibration from the first `result`. Until that first result arrives, budget enforcement within a turn relies on the backstop.

---

## Appendix A: Verification log (2026-12-01, CLI 2.1.331, `--model haiku`, effort low)

| Probe | What was run | Observed |
|---|---|---|
| `--help` and binary strings | `claude --help`; string table of the binary | Flags used here exist: `--tools`, `--system-prompt`, `--setting-sources`, `--strict-mcp-config`, `--mcp-config`, `--disable-slash-commands`, `--allowedTools`, `--permission-prompts`, `--effort`, `--max-budget-usd`, `--autocompact`, `--session-id`, `--resume`, `--no-session-persistence`, `--include-partial-messages`, `--system-prompt-snapshot`. Hidden flags in the option table: `--max-turns`, `--system-prompt-file`, `--append-system-prompt-file`, `--permission-prompt-tool`. Result subtypes: `error_max_turns`, `error_max_budget_usd`, `error_during_execution`. Env vars present: `ENABLE_TOOL_SEARCH`, `MCP_TOOL_TIMEOUT`, `MAX_MCP_OUTPUT_TOKENS`, `DISABLE_AUTO_COMPACT`, `CLAUDE_CODE_PROMPT_CACHE_TTL`, `CLAUDE_STREAM_IDLE_TIMEOUT_MS`, `CLAUDE_CODE_DISABLE_*`. |
| P1 | `--tools ""`, `--system-prompt`, sdk MCP server with 2 tools, `--allowedTools mcp__strix`, `--permission-prompts none`; ask for 2 tool calls | init `tools` = only `mcp__strix__*`; MCP handshake over `control_request mcp_message`; `tools/call._meta["claudecode/toolUseId"]` equals the `tool_use.id`; `result` has `total_cost_usd`, `usage` (incl. `cache_creation.ephemeral_1h_input_tokens`), `modelUsage[m].{costUSD, contextWindow=1000000, costBasis:"list"}`, `num_turns`, `terminal_reason`, `safety_stops`; `rate_limit_event{rateLimitType:"five_hour", utilization, resetsAt, status:"allowed"}`. |
| P2 | `--system-prompt-file`, `--include-partial-messages`; 3 tool calls in one response (2 slow); image tool result; second user message on the same stdin, interrupted after 1.5 s; third message | The hidden `--system-prompt-file` works. MCP calls from one response were dispatched serially (the second waited for the first). An image content block passed to the model. Multi-turn works on one process, and `system/init` is re-emitted per turn. `interrupt` → `control_response {still_queued: []}`, `"[Request interrupted by user]"`, `result.stop_reason=null`, and the next turn works. `total_cost_usd` is cumulative per session. Every `assistant` content-block message repeats the same API `usage`, so usage must be de-duplicated by `message.id`. |
| P3 | `initialize.hooks` `PostToolUse` on `mcp__strix__finish_scan` replying `{"continue": false}`; `PreToolUse` on all tools | `hook_callback` requests arrive with `callback_id`. After `finish_scan`'s result the turn ended with `result.stop_reason="tool_use"` and **no further model request**, even though the prompt asked for a 300-word follow-up. |
| P4 | Same as P1 with `ANTHROPIC_BASE_URL` → local server returning 400 (nothing spent) | Exact request: system = [billing header, SDK identity line, Strix prompt] with 1 h `cache_control`; `tools` = only Strix tools with `input_schema` byte-identical to the MCP `inputSchema`; first user message carries an account `<system-reminder>`; trailing `role:"system"` `# Environment` message; `thinking: adaptive`; `output_config.effort`; `max_tokens: 128000`. `CLAUDE_CODE_DISABLE_ATTACHMENTS/CLAUDE_MDS/AUTO_MEMORY/BACKGROUND_TASKS=1` did not remove the reminder or the environment message. |
| P5 | `claude auth status --json` | Keys: `loggedIn`, `authMethod`, `apiProvider`, `subscriptionType`, `configDirectory`, plus identity fields (not logged). |
| P6 (R3, WP2) | sdk server with `timeout`, `alwaysLoad`, `disableAutoBackground`; one MCP tool that sleeps 6 s; `CLAUDE_CODE_MCP_AUTO_BACKGROUND_MS=1500`; 4 haiku runs (≈ $0.0006). Binary: the auto-background delay function returns 0 for `type=="sdk" && disableAutoBackground===true`; the sdk schema parses these keys with `.catch(undefined)`, so a bad value is dropped silently rather than rejected. | **R3 resolved: all three keys are accepted (server `connected`).** (A) No keys, default env: not backgrounded; in `-p` mode auto-backgrounding is off unless `CLAUDE_AUTO_BACKGROUND_TASKS` is set. (A2) No keys + `CLAUDE_AUTO_BACKGROUND_TASKS=1`: after 2 s the CLI emitted `system/task_started`, returned the synthetic tool_result "…was moved to the background as task …", and the model answered with that text. **This is the R3 failure mode, and it is reachable through an inherited env var.** (B) The same env + `disableAutoBackground:true`: the real result arrived inline after 6 s. (C) `timeout:2000` (no `MCP_TOOL_TIMEOUT`): tool_result `is_error`, "MCP server \"strix\" tool \"slow_wait\" timed out after 2s", so per-server `timeout` is enforced. On that timeout the CLI did **not** send `control_cancel_request`; the Strix handler keeps running and its late reply is ignored. Keep `disableAutoBackground:true` and `timeout:86400000`, and strip `CLAUDE_AUTO_BACKGROUND_TASKS` from the worker env. `alwaysLoad` is accepted, but its effect on deferral was not exercised (`ENABLE_TOOL_SEARCH=false` already covers it). The `claude_code_live` Haiku probe pins B. The capture test (P4 envelope) passed unchanged. Note: a 400 from the API produced `result.subtype="success"` with `is_error:true`, `api_error_status:400`, so code must check `is_error` and not only `subtype`. |

## Appendix B: Message cheat-sheet (as used by Strix)

```jsonc
// Strix → CLI
{"type":"control_request","request_id":"i1","request":{"subtype":"initialize","hooks":{…}}}
{"type":"user","message":{"role":"user","content":[{"type":"text","text":"…"}]}}
{"type":"control_request","request_id":"x1","request":{"subtype":"interrupt"}}
{"type":"control_response","response":{"subtype":"success","request_id":"<cli id>","response":{"mcp_response":{…}}}}
{"type":"control_response","response":{"subtype":"success","request_id":"<cli id>","response":{"continue":false,"stopReason":"…"}}}

// CLI → Strix
{"type":"system","subtype":"init","session_id":"…","model":"claude-…","tools":[…],"mcp_servers":[…],"claude_code_version":"2.1.331",…}
{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"…"}},"parent_tool_use_id":null}
{"type":"assistant","message":{"id":"msg_…","content":[{"type":"tool_use","id":"toolu_…","name":"mcp__strix__exec_command","input":{…}}],"usage":{…}}}
{"type":"control_request","request_id":"…","request":{"subtype":"mcp_message","server_name":"strix","message":{"method":"tools/call","params":{"name":"exec_command","arguments":{…},"_meta":{"claudecode/toolUseId":"toolu_…"}},"jsonrpc":"2.0","id":2}}}
{"type":"control_request","request_id":"…","request":{"subtype":"hook_callback","callback_id":"strix_post","input":{…}}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"toolu_…","content":[…]}]}}
{"type":"rate_limit_event","rate_limit_info":{"status":"allowed|allowed_warning|rejected","rateLimitType":"five_hour|seven_day|…","utilization":0.1,"resetsAt":1796143800,…}}
{"type":"system","subtype":"compact_boundary","compact_metadata":{"trigger":"auto","pre_tokens":…,"post_tokens":…}}
{"type":"result","subtype":"success|error_max_turns|error_max_budget_usd|error_during_execution","is_error":false,"stop_reason":"end_turn|tool_use|refusal|null","total_cost_usd":…,"usage":{…},"modelUsage":{…},"session_id":"…"}
```
