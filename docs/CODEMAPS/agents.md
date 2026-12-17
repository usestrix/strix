# Agents Codemap (`strix/agents`)

Generated: 2026-12-17

**Purpose:** builds the root pentest agent and its sub-agents: renders the system prompt, wires the tool set, and wraps every tool call with fork guards (secret placeholders, bounded output, found-secret masking, action approval).

**Entry Points:** `build_strix_agent` (`strix/agents/factory.py`), `render_system_prompt` (`strix/agents/prompt.py`)

## Architecture

```
core/runner.py: run_strix_scan
  -> build_strix_agent(...)                  factory.py
       -> render_system_prompt(...)           prompt.py  -> prompts/system_prompt.jinja
       |    render_scope_prompt(...)          prompt.py  -> prompts/scope.jinja
       -> tool wiring (imports strix/tools/*)
       -> per-tool wrappers:
            _with_secrets / _wrap_exec_command   shell placeholders -> values
            _bound_result / _masked              output bounding, secret masking
            separate_tool_timeout + check_action action approval (core/action_approvals.py)
       -> Shell / Filesystem capabilities bound to the sandbox session
  make_child_factory(...)                    factory.py: builds sub-agents the same way
```

## Key Modules

| Module | Purpose | Key symbols |
|--------|---------|-------------|
| `strix/agents/__init__.py` | Empty package marker | none |
| `strix/agents/factory.py` | Agent construction and per-tool wrapping | `build_strix_agent`, `make_child_factory`, `_with_secrets`, `_wrap_exec_command`, `_wrap_write_stdin`, `_configure_shell_tools`, `_bound_result`, `_masked`, `_with_coerced_arguments`, `_wrap_apply_patch` |
| `strix/agents/prompt.py` | Jinja system prompt rendering and skill resolution | `render_system_prompt`, `render_scope_prompt`, `_resolve_skills`, `SystemPromptError` |
| `strix/agents/prompts/system_prompt.jinja` | Main system prompt template | Jinja template |
| `strix/agents/prompts/scope.jinja` | Per-run block shared by every agent: scope, authorized targets, the user's instructions, rate limit, report language, CVSS version, MCP | Jinja template |

Knowledge packs the agents load at run time live in `strix/skills/` (`load_skill` tool, `strix/tools/load_skill/tool.py`), not in this package.

## Data Flow

1. `run_strix_scan` (`strix/core/runner.py`) passes the scan config and a per-scan context into `build_strix_agent`.
2. `render_system_prompt` resolves the requested skills (`_resolve_skills`) and renders the template; the prompt carries only the instructions the scan can use.
3. Every `FunctionTool` the agent receives is wrapped: arguments are coerced to the schema, shell commands get vault placeholders substituted (`_with_secrets`), results are bounded (`_bound_result`, via `strix/tools/output_store.py`), and values the vault knows are masked (`_masked`).
4. Before a tool runs, `check_action` (`strix/core/action_approvals.py`) can refuse it; a refusal comes back to the model as text, not as an exception.
5. Sub-agents are created through `make_child_factory`, so they inherit the same wrappers.

## Fork Features Here

- **Lean per-scan prompts:** `render_system_prompt` and `scope.jinja` include only the sections a scan uses.
- **Secrets stay out of the model:** `_with_secrets` and `_wrap_exec_command` run the `{{secret:...}}` substitution at the last moment; `_masked` hides values in results (uses `strix/core/secrets_vault.py` and `strix/core/found_secrets.py`).
- **Bounded tool output:** `_bound_result` and `_tool_output_limits` keep long output out of the conversation.
- **Action approval:** `separate_tool_timeout` and `check_action` (see `strix/core/action_approvals.py`, `ActionApprovalGuard`).
- **Hard scope** refusals happen inside the tools (`strix/core/scope_policy.py`), not here.

## External Dependencies

- `openai-agents` - `FunctionTool`, `CustomTool`, `RunContextWrapper` types used by the wrappers
- `jinja2` - prompt templates

## Related Areas

- [core.md](core.md) - runner that calls `build_strix_agent`, secret vault, scope policy
- [tools.md](tools.md) - the tool families wired in here
- [runtime.md](runtime.md) - sandbox session the Shell and Filesystem tools run in
- [INDEX.md](INDEX.md)
