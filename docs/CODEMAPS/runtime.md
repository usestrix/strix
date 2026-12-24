# Runtime Codemap (`strix/runtime`, `containers/`)

Updated: 2026-12-24

**Purpose:** starts and stops the Docker sandbox the agents work in, sets the sandbox's proxy environment and the proxy calls, and enforces hard scope on the network side through the scope warden. The container scripts in `containers/` are the in-sandbox half of the same job.

**Entry Points:** `session_manager.create_or_reuse` and `session_manager.cleanup` (`strix/runtime/session_manager.py`), `StrixDockerSandboxClient` (`strix/runtime/docker_client.py`), `start_warden` and `lock_sandbox` (`strix/runtime/scope_warden.py`), `get_backend` (`strix/runtime/backends.py`)

## Architecture

```
core/runner.py
  -> session_manager.create_or_reuse        session_manager.py
       -> backends.get_backend("docker")    backends.py
            -> StrixDockerSandboxClient    docker_client.py   (uses connect_docker)
                 _apply_hard_scope         (cap_drop NET_ADMIN/NET_RAW, STRIX_HARD_SCOPE=1)
                 _apply_sandbox_gpu / _apply_resource_limits / _apply_log_limits
                 _start_scope_warden  ->   scope_warden.prepare_sandbox
                                           scope_warden.start_warden   (2nd container, NET_ADMIN)
                                           scope_warden.lock_sandbox
       -> SandboxBackend (proxy calls over a ProgramChannel of one Docker exec stream; proxy_api.py serve runs in the sandbox; owlpellet runs there too; no port published)
  -> ... scan runs ...
  -> session_manager.cleanup(scan_id)

Sandbox container entrypoint: containers/strix-scope-gate.sh
  -> waits for the warden's ready marker, then runs docker-entrypoint.sh
Warden container: containers/scope-warden.sh (nftables + dnsmasq)
```

## Key Modules

| Module | Purpose | Key symbols |
|--------|---------|-------------|
| `session_manager.py` | Creates or reuses a scan's sandbox, stages files, cleans up | `create_or_reuse`, `cleanup`, `build_bind_mounts`, `build_extra_file_archive`, `stage_extra_files`, `_proxy_env` |
| `backends.py` | Registry of sandbox backends (Docker is the only one wired) | `get_backend`, `register_backend`, `supported_backends`, `backend_supports_bind_mounts`, `_docker_backend` |
| `docker_client.py` | Docker-specific sandbox session and create-time options; starts programs in the sandbox with one exec stream each for the proxy calls | `StrixDockerSandboxClient`, `StrixDockerSandboxSession`, `ProgramChannel`, `open_channel`, `start_program`, `_apply_hard_scope`, `_start_scope_warden`, `_apply_sandbox_devices`, `_apply_run_labels` |
| `docker_connection.py` | Finds the Docker endpoint and connects | `connect_docker`, `resolve_docker_endpoint`, `DockerEndpoint`, `DockerConnectionError` |
| `sandbox_image.py` | Builds the default sandbox image on this computer from `containers/Dockerfile.fork` ([ADR-0031](../adr/0031-sandbox-image-built-on-the-users-computer.md)) | `DEFAULT_IMAGE`, `find_former_image`, `build_files`, `build_sandbox_image`, `SandboxImageError` |
| `scope_warden.py` | Builds and runs the network warden for hard scope | `WardenPlan`, `build_plan`, `render_nft`, `render_dnsmasq`, `prepare_sandbox`, `start_warden`, `lock_sandbox`, `stop_warden`, `blocked_connections`, `active_blocked`, `exact_hosts`, `oast_domains` |
| `deferred_session.py` | Sandbox session created lazily, after config is known | `DeferredSandboxClient`, `DeferredSandboxSession` |
| `status.py` | Type alias for a status-line callback | `StatusSink` |

### Container scripts (`containers/`)

| File | Purpose |
|------|---------|
| `Dockerfile` | Upstream-style sandbox image (multi-stage; Go tools built in a builder stage) |
| `Dockerfile.base` | amberowl's own base: Kali and the tools without a layer of the Strix image. Only built for tests so far ([ADR-0047](../adr/0047-own-base-image.md)) |
| `Dockerfile.fork` | Fork sandbox: adds nftables, dnsmasq-base, wordlists, cracking tools; builds `owlpellet` from `containers/proxy` into the image, makes a new certificate authority for each build, and copies `proxy_api.py` and the modules it imports for sandbox scripts |
| `proxy/` | `owlpellet`, the recording proxy in Go (`main.go`, `proxy.go`, `recorder.go`, `session.go`, `http2.go`, `websocket.go`, `tls.go`, `certs.go`, `send.go`); it listens on `127.0.0.1:48080` and writes the history to SQLite |
| `docker-entrypoint.sh` (search index) | After the proxy is ready, starts `proxy_api.py index` under `nice -n 19`, again within 5 seconds if it ends, so `history-index.db` is kept current |
| `scope-warden.sh` | Warden: reads `STRIX_NFT_RULES` and `STRIX_DNSMASQ_CONF` (base64) and applies them |
| `strix-scope-gate.sh` | Entrypoint wrapper: under `STRIX_HARD_SCOPE=1` waits for `/run/strix-scope/ready` (written once the warden is up), then execs `docker-entrypoint.sh` |
| `docker-entrypoint.sh` | Remaps the `pentester` UID/GID to `STRIX_HOST_UID`/`STRIX_HOST_GID`; starts `owlpellet` on `127.0.0.1:48080` (started again if it ends); sets the proxy environment and adds the proxy's certificate authority to the browser trust store; then runs the command in `/workspace`. `STRIX_DISABLE_PROXY=1` skips the proxy part |
| `fork-check.sh` | Build-time check that upstream tools exist and fork additions are present, that `proxy_api` imports, and that the upstream image's proxy is gone |
| `opengrep-rules/` | Local opengrep rule set (for example `github-owned-action-not-pinned-to-commit-sha.yaml`) |

## Data Flow

1. `create_or_reuse` resolves the backend and builds bind mounts and staged extra files.
2. `StrixDockerSandboxClient` creates the sandbox. With hard scope on, `_apply_hard_scope` drops `NET_ADMIN` and `NET_RAW`, refuses FUSE mounts and `/dev/net/tun`, and sets `STRIX_HARD_SCOPE=1`.
3. `_start_scope_warden` runs `prepare_sandbox` (resolves hosts from `ScopePolicy` in `strix/core/scope_policy.py`), then `start_warden` with the rules from `build_plan` / `render_nft` / `render_dnsmasq`, then `lock_sandbox`. The sandbox shares the warden's network namespace.
4. The gate script keeps the sandbox waiting until the warden writes its ready marker (on a tmpfs, so a restarted container waits again).
5. During the scan, `blocked_connections` reads warden logs; `strix/core/runner.py` records scope blocks.
6. `cleanup` drops the cache entry and deletes the sandbox; `StrixDockerSandboxClient.delete` kills the container and stops its warden (`wardens_for` / `stop_warden`).

## Fork Features Here

- **Hard scope, network side:** `scope_warden.py`, `_apply_hard_scope`, `_start_scope_warden`, `containers/scope-warden.sh`, `containers/strix-scope-gate.sh` (`--hard-scope`, `--scope-allow`, `--scope-passage`). The tools side is in [core.md](core.md).
- **Sandbox image:** built on the user's computer by `build_sandbox_image` (`strix/runtime/sandbox_image.py`) from `containers/Dockerfile.fork`; `containers/fork-check.sh` checks it. `STRIX_IMAGE` names another image.
- **Sandbox GPU and devices:** `_apply_sandbox_gpu` (`STRIX_SANDBOX_GPU`), `_apply_sandbox_devices` (`STRIX_DOCKER_SANDBOX_DEVICES`), `_apply_sandbox_network` (`STRIX_DOCKER_SANDBOX_NETWORK`).
- **Resource limits and log caps:** `_apply_resource_limits` (`STRIX_SANDBOX_MEM_LIMIT`, `STRIX_SANDBOX_CPUS`, `STRIX_SANDBOX_PIDS_LIMIT`, `STRIX_SANDBOX_SHM_SIZE`), `_apply_log_limits` (`STRIX_SANDBOX_LOG_MAX_SIZE`, `STRIX_SANDBOX_LOG_MAX_FILE`).
- **Run labels:** `_apply_run_labels` (`STRIX_RUN_ID`, `STRIX_RUN_TYPE`).
- **Recording proxy:** `_proxy_env` in `session_manager.py` (proxy environment of the sandbox), `SandboxBackend` in `strix/tools/proxy/sandbox_backend.py` (proxy calls), `open_channel` in `docker_client.py` (their exec stream), `containers/proxy/` (the proxy), `containers/docker-entrypoint.sh` (starts it and the search index). No port is published (`exposed_ports=()`).

## External Dependencies

- `docker` (Python SDK) - container create, exec and logs
- `openai-agents` sandbox module (`agents.sandbox`) - `DockerSandboxClient` and `DockerSandboxSession` base classes
- Container tools in the sandbox image: nftables, dnsmasq (`nftset` support needs dnsmasq >= 2.87), `owlpellet` (built from `containers/proxy`, Go)

## Related Areas

- [core.md](core.md) - `run_strix_scan` drives this area; `scope_policy.py` supplies hosts
- [agents.md](agents.md) - the Shell and Filesystem tools run in this sandbox
- [INDEX.md](INDEX.md)
