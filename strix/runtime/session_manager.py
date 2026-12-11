"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import logging
import os
import sys
import tarfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import EnvEntry, Environment, EnvValue, Manifest

from strix.config import load_settings
from strix.runtime.backends import backend_supports_bind_mounts, get_backend
from strix.runtime.caido_bootstrap import bootstrap_caido, start_proxy_fallback
from strix.runtime.caido_handle import CaidoBootstrapHandle
from strix.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession
from strix.runtime.egress import PRIVATE_CAIDO_PORT, start_egress_guard


if TYPE_CHECKING:
    from collections.abc import Awaitable

    from agents.sandbox.session import BaseSandboxSession

    from strix.core.host_scope import HostScope
    from strix.runtime.status import StatusSink


logger = logging.getLogger(__name__)


# In-container Caido sidecar port (matches the image's caido-cli bind).
_CONTAINER_CAIDO_PORT = 48080
_DISABLE_PROXY_ENV = "STRIX_DISABLE_PROXY"
# agent-browser's own bypass list, honoured ahead of NO_PROXY.
_BROWSER_BYPASS_ENV = "AGENT_BROWSER_PROXY_BYPASS"
_LOOPBACK_NO_PROXY = "localhost,127.0.0.1"


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"

_PROTECTED_METADATA_NAMES = (".git", ".agents", ".codex")

# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".strix-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644


def _host_identity_env() -> dict[str, str]:
    # Read the platform through a local so it is not narrowed to whichever OS is
    # type-checking: comparing sys.platform directly makes one of these branches
    # statically dead, and which one flips between Linux and macOS.
    platform_name: str = sys.platform
    if platform_name != "linux":
        return {}
    # Bind-mount ownership only needs mapping on Linux, where the container uid
    # must match the host's.
    return {"STRIX_HOST_UID": str(os.getuid()), "STRIX_HOST_GID": str(os.getgid())}


def _caido_ports(*, proxy: bool, host_scope: HostScope | None) -> tuple[int, tuple[int, ...]]:
    """The port Caido listens on inside the container, and the ports to expose.

    With a host scope in force the guard owns the port the proxy environment
    names, so Caido moves to a private port and both are exposed: the host
    reaches the guard through one and the Caido API through the other.
    """
    caido_port = PRIVATE_CAIDO_PORT if host_scope is not None else _CONTAINER_CAIDO_PORT
    if not proxy:
        return caido_port, ()
    if host_scope is None:
        return caido_port, (_CONTAINER_CAIDO_PORT,)
    return caido_port, (_CONTAINER_CAIDO_PORT, caido_port)


def _container_proxy_url() -> str:
    """The URL the sandbox's proxy environment must name.

    Always the guard's port. With no host scope nothing listens in front of
    Caido and the guard is not started, so that port is Caido's own and the
    value is unchanged. With a scope the guard owns the port and Caido moves to
    ``PRIVATE_CAIDO_PORT`` behind it, so naming Caido here would route the
    sandbox's HTTP(S) traffic around the guard entirely.
    """
    return f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"


def _sandbox_environment(
    *,
    proxy: bool,
    host_scope: HostScope | None = None,
) -> dict[str, str | EnvValue | EnvEntry]:
    """The environment every sandbox process starts with.

    ``http_proxy`` and friends name the guard's port, never Caido's: a scoped
    run's HTTP(S) traffic has to pass the destination check, and naming Caido's
    private port here would hand the sandbox a route around it.

    Under a scope, loopback is *not* in ``NO_PROXY``: a request to
    ``127.0.0.1:<caido_port>`` would otherwise connect straight to Caido's guest
    API and reach any host through it without the guard seeing the destination.
    The one client that legitimately talks to loopback is the browser's CDP
    connection, and it carries its own bypass variable, so the exemption is
    narrow rather than global.
    """
    return {
        "PYTHONUNBUFFERED": "1",
        "HOST_GATEWAY": "host.docker.internal",
        **_host_identity_env(),
        **_proxy_env(_container_proxy_url(), enabled=proxy, host_scope=host_scope),
    }


def _proxy_env(
    proxy_url: str,
    *,
    enabled: bool,
    host_scope: HostScope | None = None,
) -> dict[str, str]:
    if not enabled:
        return {_DISABLE_PROXY_ENV: "1"}
    env = {
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "ALL_PROXY": proxy_url,
        # Unscoped, Caido itself is the proxy, so loopback only has to stay out
        # of its way. Scoped, the guard is the proxy and every destination has
        # to reach it, loopback included.
        "NO_PROXY": "" if host_scope is not None else _LOOPBACK_NO_PROXY,
    }
    if host_scope is not None:
        # The browser's CDP client is the one loopback talker that must keep
        # connecting directly; agent-browser honours its own bypass variable
        # before NO_PROXY, so this exempts the CDP connection alone.
        env[_BROWSER_BYPASS_ENV] = _LOOPBACK_NO_PROXY
    return env


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bind_mounts: list[dict[str, Any]] = []
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        resolved = Path(host_path).expanduser().resolve()
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        read_only = bool(src.get("read_only"))
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": read_only})
        if src.get("protect_metadata") and not read_only:
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        entries[ws_subdir] = LocalDir(src=Path(host_path).expanduser().resolve())
    return entries


def _extra_file_rel_path(workspace_path: str) -> str | None:
    """Validate an extra-file target path and return it relative to /workspace.

    Only absolute paths under the workspace root are accepted; anything else
    (including ``..`` traversal segments) is rejected so callers cannot place
    orchestrator-provided content outside the sandbox workspace.
    """
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    # Control characters would let a path break out of the single line it is
    # rendered on in the agent task, so the path is rejected rather than escaped.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    """Workspace-relative roots the local sources occupy (e.g. ``["repo"]``)."""
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    """True when an extra-file path would land on or inside a source tree.

    An exact match would replace the whole source tree with one file (a
    manifest ``entries`` key collision); a path nested under a source root
    would race the source upload; a path that is an ancestor of a source root
    would shadow the directory the source materializes into.
    """
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack extra files into one tar archive rooted at ``/workspace``.

    Each item is ``{"workspace_path": "/workspace/<rel>", "content": bytes|str}``
    and becomes a regular-file member at ``<rel>``. Extracting the archive as
    the sandbox user (see ``stage_extra_files``) leaves every file owned by
    that user, so the agent can edit it and create siblings. Invalid items —
    including paths that collide with a ``local_sources`` tree or with an
    earlier extra file — are skipped with a warning. Returns ``None`` when no
    valid file remains.
    """
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in _PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


async def _guard_then_bootstrap(
    session: Any,
    *,
    host_url: str,
    container_url: str,
    upstream: str | None,
    host_scope: HostScope | None,
    guard_port: int,
    caido_port: int,
    report: Any,
) -> Any:
    """Start the host-scope guard (when asked for), then reach Caido behind it."""
    if host_scope is not None:
        report("Enforcing the host scope")
        await start_egress_guard(
            session,
            scope=host_scope,
            guard_port=guard_port,
            caido_port=caido_port,
        )
    return await _bootstrap_or_fall_back(
        session,
        host_url=host_url,
        container_url=container_url,
        upstream=upstream,
        fallback_port=caido_port,
    )


async def _bootstrap_or_fall_back(
    session: Any,
    *,
    host_url: str,
    container_url: str,
    upstream: str | None,
    fallback_port: int = _CONTAINER_CAIDO_PORT,
) -> Any:
    try:
        return await bootstrap_caido(session, host_url=host_url, container_url=container_url)
    except Exception:
        await _start_pass_through(session, upstream, port=fallback_port)
        raise


async def _start_pass_through(session: Any, upstream: str | None, *, port: int) -> None:
    try:
        started = await start_proxy_fallback(session, port=port, upstream=upstream)
    except Exception:
        logger.exception("Pass-through proxy raised after the Caido bootstrap failed")
        return
    if started:
        logger.warning("Caido bootstrap failed; sandbox traffic now uses a pass-through proxy")
    else:
        logger.error("Caido bootstrap failed and the pass-through proxy did not start")


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    proxy: bool = True,
    proxy_upstream: str | None = None,
    host_scope: HostScope | None = None,
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up. ``extra_files`` may
    also be an awaitable resolving to that list: provisioning starts at once and
    the files are awaited only when the sandbox is ready to receive them.

    ``proxy=False`` brings the sandbox up without the Caido proxy: nothing is
    routed through it and the bundle's ``caido_client`` is ``None``.

    ``host_scope`` turns on host-scope enforcement: an enforcing proxy takes the
    port the sandbox's proxy environment already names, Caido moves behind it on
    a private port, and an out-of-scope HTTP(S) request is refused before it
    leaves the sandbox. ``None`` (the default) leaves the network path exactly
    as it is today.

    When the Caido bootstrap fails, a pass-through proxy takes over Caido's port
    so the sandbox keeps its network. ``proxy_upstream`` (``host:port``) names
    the proxy Caido forwards to inside the sandbox, if any; the pass-through
    then relays only to it.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    backend_name = load_settings().runtime.backend
    backend = get_backend(backend_name)

    if backend_supports_bind_mounts(backend_name):
        bind_mounts = build_bind_mounts(local_sources)
        entries: dict[str | Path, BaseEntry] = {}
    else:
        bind_mounts = []
        entries = build_manifest_entries(local_sources)

    # Caido runs as an in-container sidecar; HTTP(S) traffic from any
    # process started via ``session.exec`` (the SDK's Shell tool, etc.)
    # picks up these env vars automatically. ``NO_PROXY`` keeps the
    # agent-browser CDP daemon's localhost traffic from looping back
    # through Caido.
    caido_port, exposed_ports = _caido_ports(proxy=proxy, host_scope=host_scope)
    # Caido's own address inside the container. With a scope it is the private
    # port behind the guard, so it serves bootstrap and guest login only: the
    # proxy environment points at the guard (see ``_sandbox_environment``).
    container_caido_url = f"http://127.0.0.1:{caido_port}"
    manifest = Manifest(
        entries=entries,
        environment=Environment(value=_sandbox_environment(proxy=proxy, host_scope=host_scope)),
    )

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s)",
        scan_id,
        backend_name,
        image,
    )

    async def _bring_up() -> tuple[Any, Any]:
        report("Starting sandbox container")
        client, session = await _create_or_discard(
            backend(
                image=image,
                manifest=manifest,
                exposed_ports=exposed_ports,
                bind_mounts=bind_mounts,
            )
        )
        try:
            extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
            if extra_file_archive is not None:
                report("Placing workspace files")
                await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise
        return client, session

    async def _caido_url(session: Any) -> str:
        report("Setting up the proxy")
        caido_endpoint = await session.resolve_exposed_port(caido_port)
        scheme = "https" if caido_endpoint.tls else "http"
        host_caido_url = f"{scheme}://{caido_endpoint.host}:{caido_endpoint.port}"
        logger.debug("Caido host endpoint resolved: %s", host_caido_url)
        return host_caido_url

    async def _caido(session: Any, host_caido_url: str) -> Any:
        return await _guard_then_bootstrap(
            session,
            host_url=host_caido_url,
            container_url=container_caido_url,
            upstream=proxy_upstream,
            host_scope=host_scope,
            guard_port=_CONTAINER_CAIDO_PORT,
            caido_port=caido_port,
            report=report,
        )

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        deferred = DeferredSandboxSession(
            bring_up,
            manifest=manifest,
            exposed_ports=exposed_ports,
        )

        async def _caido_when_up() -> Any:
            session = await deferred.resolve()
            return await _caido(session, await _caido_url(session))

        bundle = {
            "client": DeferredSandboxClient(deferred),
            "session": deferred,
            "caido_client": CaidoBootstrapHandle(
                asyncio.create_task(_caido_when_up(), name=f"caido-bootstrap-{scan_id}")
            )
            if proxy
            else None,
        }
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    client, session = await _bring_up()
    bundle = {
        "client": client,
        "session": session,
        "caido_client": CaidoBootstrapHandle(
            asyncio.create_task(
                _caido(session, await _caido_url(session)), name=f"caido-bootstrap-{scan_id}"
            )
        )
        if proxy
        else None,
    }
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


_DISCARD_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        discard = asyncio.create_task(_discard_when_created(pending))
        _DISCARD_TASKS.add(discard)
        discard.add_done_callback(_DISCARD_TASKS.discard)
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never made it into the cache."""
    try:
        await client.delete(session)
    except Exception:  # noqa: BLE001
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


async def cleanup(scan_id: str) -> None:
    """Tear down ``scan_id``'s container and drop its cache entry.

    Best-effort: any error during ``client.delete`` is logged and
    swallowed. We never want a cleanup failure to prevent the next
    scan from starting; the worst case is a stranded container that
    Docker's normal reaping will catch on next ``docker prune``.
    """
    bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        return

    caido_client = bundle.get("caido_client")
    if caido_client is not None:
        try:
            await caido_client.aclose()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): caido_client.aclose() raised", scan_id, exc_info=True)

    client = bundle["client"]
    try:
        await client.delete(bundle["session"])
        logger.info("Cleaned up sandbox session for scan %s", scan_id)
    except Exception:
        logger.exception(
            "cleanup(%s): client.delete raised; container may need manual reaping",
            scan_id,
        )

    docker_client = getattr(client, "docker_client", None)
    if docker_client is not None:
        try:
            docker_client.close()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)
