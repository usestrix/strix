# Tools Codemap (`strix/tools`)

Updated: 2026-12-24

**Purpose:** host-side function tools the agents call (one package per tool family), plus the MCP client that exposes external tool servers. Shell and filesystem tools are not here: the SDK's `Shell` and `Filesystem` capabilities run them inside the sandbox.

**Entry Points:** `strix/tools/__init__.py` (docstring only; import families directly), family modules imported by `strix/agents/factory.py`, `connect_mcp_servers` (`strix/tools/mcp/client.py`)

## Architecture

```
agents/factory.py  (imports each family's tools.py / tool.py)
  -> proxy/tools.py        list_requests, view_request, repeat_request, ...  -> proxy/backend.py (ProxyBackend)
                                                                 -> proxy/sandbox_backend.py -> python3 -m owlpellet serve (in the sandbox, one stream per process, calls as JSON lines)
                                                                 -> history.db (SQLite, written by the proxy)
                                                                 -> history-index.db (filled by python3 -m owlpellet index in the sandbox)
  -> reporting/tool.py     create_vulnerability_report, list_reports, ...
  -> agents_graph/tools.py create_agent, wait_for_agents, send_message_to_agent, ...
  -> coverage, notes, todo, thinking, wait_for_user, finish, load_skill
  -> fork families: diff_replay, probe_anomalies, test_objects, app_model,
                    attack_chains, threat_model, retest, web_search
  -> mcp/                  loader -> registry -> client (external MCP servers)
output_store.bound_and_store  bounds every long result before it returns
```

## Key Modules

| Module | Purpose | Tools (agent-facing names) |
|--------|---------|------------------------------|
| `proxy/tools.py` | Agents' proxy tools (history, replay, sitemap, scope) on top of `ProxyBackend` | `list_requests`, `view_request`, `repeat_request`, `target_health`, `list_sitemap`, `view_sitemap_entry`, `scope_rules` |
| `proxy/backend.py` | Interface the proxy tools use: the recorded traffic and replays of one scan, in the types of owlpellet | `ProxyBackend` |
| `proxy/sandbox_backend.py` | `ProxyBackend` implementation: keeps up to 8 idle `python3 -m owlpellet serve` processes in the sandbox, each working on one call at a time over a channel from `docker_client.py`, and reads the JSON answers. No port, no token | `SandboxBackend`, `Channel` |
| [owlpellet](https://github.com/jakobkretz/owlpellet) (its own repository) | The recording proxy and its Python package. The host uses its types (`owlpellet.backend`) and its reading and changing of requests (`owlpellet.message`). In the sandbox, `python3 -m owlpellet serve` answers the host, `index` keeps the search index, and scripts import `owlpellet`. Its functions do not check the hard scope | `list_requests`, `view_request`, `repeat_request`, `send_request`, `list_sitemap`, `view_sitemap_entry`, `scope_rules` |
| `proxy/replay_transport.py` | Replay transport (`ProxyTransport`) for `diff_replay` and `probe_anomalies`; hard-scope and vault hooks | `ProxyTransport`, `request_refusal` and `get_vault().substitute_request` call sites |
| `reporting/tool.py` | Files, updates and deletes findings; CVSS and CWE checks | `create_vulnerability_report`, `update_vulnerability_report`, `delete_vulnerability_report`, `create_dependency_report`, `list_reports`, `get_report` |
| `reporting/evidence_links.py` | Ties verified evidence to request ids and the coverage ledger | `with_replay_exchanges`, `link_coverage` |
| `agents_graph/tools.py` | Sub-agent graph and messaging | `view_agent_graph`, `send_message_to_agent`, `wait_for_agents`, `create_agent`, `agent_finish`, `stop_agent` |
| `finish/tool.py` | Ends the scan with a coverage summary | `finish_scan` |
| `coverage/tools.py` | Records which surfaces were tested, and the attempts made on open ones | `record_coverage`, `update_coverage`, `list_coverage`, `record_attempt`, `open_leads_block` |
| `coverage/replay_hint.py` | One reminder per agent and tool when a row closes as safe and a replay tool fits captured requests; one question per agent and surface when a stored-payload test wrote to the target: was that write allowed? Never blocks | `replay_hint`, `write_hint` (used by `coverage/tools.py`) |
| `todo/tools.py` | Per-agent task list | `create_todo`, `list_todos`, `update_todo`, `mark_todo_done`, `mark_todo_pending`, `delete_todo` |
| `notes/tools.py` | Shared run notes | `create_note`, `list_notes`, `get_note`, `update_note`, `delete_note` |
| `thinking/tool.py` | Scratch reasoning, no side effects | `think` |
| `wait_for_user/tool.py` | Pauses for the operator (interactive mode) | `wait_for_user` |
| `load_skill/tool.py` | Loads a knowledge pack from `strix/skills/` | `load_skill` |
| `web_search/tool.py` | Web search and page fetch (Perplexity or Exa) | `web_search`, `web_get_contents`; `_target_hosts` keeps the target out of queries |
| `diff_replay/` | Multi-identity replay of captured requests | `diff_replay` (engine: `run_diff_replay`) |
| `probe_anomalies/` | Mutation probes for logic and error anomalies | `probe_anomalies` (engine: `run_probe_anomalies`) |
| `test_objects/tools.py` | Registers test accounts and objects | `register_test_object` |
| `app_model/tools.py` | Application invariants | `record_invariant`, `list_invariants` |
| `attack_chains/tools.py` | Linked findings | `record_attack_chain`, `list_attack_chains` |
| `threat_model/tools.py` | Per-target threat model | `get_threat_model`, `save_threat_model`, `amend_threat_model`, `target_identity`, `resolve_scan_target` |
| `target_facts/tools.py` | What the target is built from, kept for later scans of it | `record_target_fact`, `get_prior_target_facts`, `hydrate_target_facts` |
| `retest/tools.py` | Records retest outcomes | `record_retest_result` |
| `output_store.py` | Bounds text by lines and bytes; spills the rest | `bound_text`, `bound_and_store`, `configure_spill_writer` |
| `nullish.py` | Treats placeholder nulls as absent | `is_nullish` |
| `mcp/loader.py` | Reads `~/.strix/mcp-servers.json` and `--mcp-config` | `load_user_mcp_configs`, `_apply_run_selection` |
| `mcp/registry.py` | Tracks connected MCP servers and their tools | `McpRegistry`, `McpConnectionEntry`, `resolve_mcp_call` |
| `mcp/client.py` | Opens stdio or HTTP MCP sessions | `connect_mcp_servers`, `dispatch_mcp_call`, `_build_server` |
| `mcp/auth.py`, `mcp/session.py`, `mcp/naming.py`, `mcp/failures.py` | Auth headers, supervised sessions, `server_tool` naming, failure records | see module |

## Data Flow

1. The model issues a tool call; the factory wrapper (see [agents.md](agents.md)) coerces arguments and substitutes secret placeholders.
2. Family code runs. Request-sending tools check scope first: replays go through `request_refusal` in `proxy/replay_transport.py` (`ProxyTransport`, used by `diff_replay/` and `probe_anomalies/`), and `connection_refusal` guards `proxy/tools.py` (`repeat_request`, from `strix/core/scope_policy.py`). The functions of `owlpellet` do not check scope themselves: sandbox scripts that call them are checked only by the network warden. `web_search/` is separate: its `_target_refusal` keeps the target out of search queries.
3. Results go to the model through `output_store.bound_and_store`; findings and state are persisted under the run's state directory (`hydrate_*_from_disk` restores them on `--resume`).
4. MCP tools: `load_user_mcp_configs` -> `McpRegistry` -> `connect_mcp_servers`; each server's tools are namespaced by server name (for example `github_list_issues`).

## Fork Features Here

- **Multi-identity and anomaly testing:** `diff_replay/`, `probe_anomalies/` (engines use `strix/core/http_diff.py`, `replay.py`, `anomaly.py`).
- **Coverage baseline:** `coverage/`.
- **Test objects, app model, attack chains, threat model, retest:** `test_objects/`, `app_model/`, `attack_chains/`, `threat_model/`, `retest/`.
- **Web search without target data:** `web_search/tool.py` (`STRIX_WEB_SEARCH_PROVIDER`, `STRIX_WEB_SEARCH_ALLOW_TARGET`).
- **MCP servers:** `mcp/` (`--mcp-config`, `--mcp-server`, `--mcp-exclude`, `STRIX_MCP_CONFIG`, `STRIX_MCP_ONLY`, `STRIX_MCP_EXCLUDE`).
- **Bounded output:** `output_store.py` (`STRIX_TOOL_OUTPUT_MAX_*`).

## External Dependencies

- `openai-agents` - `function_tool`, `RunContextWrapper`, MCP server types
- `mcp` (pulled in via openai-agents) - stdio and HTTP clients used by `mcp/client.py`
- `requests` - web search provider calls (`web_search/tool.py`)

## Related Areas

- [agents.md](agents.md) - wires these tools and wraps them
- [core.md](core.md) - scope policy and vault used by request tools
- [report.md](report.md) - consumes what the reporting and coverage tools record
- [INDEX.md](INDEX.md)
