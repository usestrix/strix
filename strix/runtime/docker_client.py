# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""StrixDockerSandboxClient — preserves the image's ENTRYPOINT and adds
NET_ADMIN/NET_RAW capabilities + host-gateway.

The SDK's ``DockerSandboxClient._create_container`` does not expose a hook for
extending ``create_kwargs`` before ``containers.create`` is called. We subclass
and reimplement the method body verbatim from the SDK source, with three
deltas:

1. Drop the SDK's ``entrypoint=["tail"]`` override; supply ``["tail", "-f",
   "/dev/null"]`` as ``command`` instead. This lets our image's
   ``docker-entrypoint.sh`` actually run — without it, the recording
   proxy never starts and nothing in the sandbox reaches the network.
2. Append NET_ADMIN/NET_RAW to ``cap_add`` (required by SYN scans
   and other raw-socket tools).
3. Add ``host.docker.internal`` → host-gateway to ``extra_hosts`` so the
   agent can reach host-served apps.

Pinned to ``openai-agents==0.14.6``. Bumping the SDK requires
re-merging the parent body. Track upstream for an injection hook.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from agents.sandbox.errors import ExposedPortUnavailableError
from agents.sandbox.manifest import Manifest
from agents.sandbox.sandboxes.docker import (
    DockerSandboxClient,
    DockerSandboxSession,
    _build_docker_volume_mounts,
    _docker_port_key,
    _manifest_requires_fuse,
    _manifest_requires_sys_admin,
)
from agents.sandbox.session.sandbox_session import SandboxSession
from agents.sandbox.types import ExecResult, ExposedPortEndpoint
from docker import errors as docker_errors  # type: ignore[import-untyped, unused-ignore]
from docker.models.containers import Container  # type: ignore[import-untyped, unused-ignore]
from docker.types import (
    DeviceRequest,  # type: ignore[import-untyped, unused-ignore]
    LogConfig,  # type: ignore[import-untyped, unused-ignore]
)
from docker.types import Mount as DockerSDKMount  # type: ignore[import-untyped, unused-ignore]
from docker.utils import parse_repository_tag  # type: ignore[import-untyped, unused-ignore]
from requests.exceptions import RequestException

from strix.core.scope_policy import scan_scope
from strix.runtime import scope_warden
from strix.runtime.deferred_session import DeferredSandboxSession


if TYPE_CHECKING:
    from collections.abc import Iterator


logger = logging.getLogger(__name__)


_SANDBOX_NETWORK_ENV = "STRIX_DOCKER_SANDBOX_NETWORK"


def _sandbox_network() -> str | None:
    value = os.environ.get(_SANDBOX_NETWORK_ENV, "").strip()
    return value or None


def _apply_sandbox_network(create_kwargs: dict[str, Any]) -> None:
    network = _sandbox_network()
    if network:
        create_kwargs["network"] = network
        create_kwargs.pop("ports", None)


_SANDBOX_DEVICES_ENV = "STRIX_DOCKER_SANDBOX_DEVICES"


def _sandbox_devices() -> list[str]:
    raw = os.environ.get(_SANDBOX_DEVICES_ENV, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _apply_sandbox_devices(create_kwargs: dict[str, Any]) -> None:
    """Pass the host devices listed in ``STRIX_DOCKER_SANDBOX_DEVICES`` through.

    Comma-separated device paths, each mapped to the same path in the container
    with ``rwm`` access. A tunnel brought up inside the sandbox (OpenVPN,
    Tailscale) needs ``/dev/net/tun``: Docker's default device cgroup denies it
    even with ``NET_ADMIN``. Unset means no extra devices.
    """
    devices = _sandbox_devices()
    if not devices:
        return
    existing = [str(item) for item in (create_kwargs.get("devices") or [])]
    for path in devices:
        spec = f"{path}:{path}:rwm"
        if spec not in existing and path not in existing:
            existing.append(spec)
    create_kwargs["devices"] = existing


def _apply_hard_scope(create_kwargs: dict[str, Any]) -> None:
    """Under ``--hard-scope``: no NET_ADMIN or NET_RAW for the sandbox, so no
    process in it can change firewall rules, send raw packets or open a
    tunnel, and the entrypoint waits for the network warden.

    Features that would let traffic leave around the warden are refused:
    privileged FUSE mounts and a TUN device.
    """
    if scan_scope() is None:
        return
    requested: list[str] = list(create_kwargs.get("cap_add") or [])
    cap_add = [cap for cap in requested if cap not in _NET_CAPS]
    if "SYS_ADMIN" in cap_add:
        raise RuntimeError(
            "--hard-scope cannot run with mounts that need SYS_ADMIN (FUSE); "
            "use bind-mount sources instead"
        )
    devices: list[object] = list(create_kwargs.get("devices") or [])
    if any("/dev/net/tun" in str(device) for device in devices):
        raise RuntimeError(
            f"--hard-scope cannot run with /dev/net/tun in {_SANDBOX_DEVICES_ENV}: "
            "a tunnel would carry traffic around the scope warden"
        )
    create_kwargs["cap_add"] = cap_add
    create_kwargs["cap_drop"] = sorted(_NET_CAPS)
    environment = dict(create_kwargs.get("environment") or {})
    environment["STRIX_HARD_SCOPE"] = "1"
    # For an nmap that a user added to the image: its raw-socket file capabilities are
    # stripped at start, and as root it would fail instead of picking connect scans.
    environment["NMAP_UNPRIVILEGED"] = "1"
    create_kwargs["environment"] = environment
    # The ready marker lives on a tmpfs, so a restarted container (new network
    # namespace, no warden rules) waits for a warden again instead of starting open.
    tmpfs = dict(create_kwargs.get("tmpfs") or {})
    tmpfs[scope_warden.SANDBOX_READY_MARKER.rsplit("/", 1)[0]] = "size=1m"
    create_kwargs["tmpfs"] = tmpfs


_NET_CAPS = frozenset({"NET_ADMIN", "NET_RAW"})


def _start_scope_warden(docker_client: Any, container_id: str, image: str) -> None:
    """Lock the sandbox's network before anything in it starts (fail closed)."""
    policy = scan_scope()
    if policy is None:
        return
    sandbox = docker_client.containers.get(container_id)
    resolvers, resolved = scope_warden.prepare_sandbox(sandbox, policy)
    plan = scope_warden.build_plan(
        policy, resolvers=resolvers, resolved=resolved, environ=dict(os.environ)
    )
    scope_warden.start_warden(docker_client, sandbox, plan, image)
    scope_warden.lock_sandbox(sandbox)
    logger.info(
        "Hard scope: network warden active for %s (%d host rule(s), %d static address(es))",
        container_id[:12],
        len(plan.allow_domains),
        len(plan.static),
    )


_SANDBOX_GPU_ENV = "STRIX_SANDBOX_GPU"


def _nvidia_device_request(docker_client: Any) -> Any | None:
    """The device request the engine can serve for NVIDIA GPUs, or None.

    A registered ``nvidia`` runtime (``nvidia-ctk runtime configure``) serves
    the classic GPU request; an engine that only discovered CDI devices needs
    the CDI driver with the device id instead.
    """
    try:
        info = docker_client.info()
    except (docker_errors.DockerException, RequestException):
        return None
    if "nvidia" in (info.get("Runtimes") or {}):
        return DeviceRequest(count=-1, capabilities=[["gpu", "compute", "utility"]])
    cdi_ids = [
        str(device.get("ID", ""))
        for device in info.get("DiscoveredDevices") or []
        if str(device.get("ID", "")).startswith("nvidia.com/gpu")
    ]
    if cdi_ids:
        wanted = "nvidia.com/gpu=all" if "nvidia.com/gpu=all" in cdi_ids else cdi_ids[0]
        return DeviceRequest(driver="cdi", device_ids=[wanted])
    return None


def _apply_sandbox_gpu(create_kwargs: dict[str, Any], docker_client: Any) -> None:
    """Hand the host's NVIDIA GPUs to the sandbox when ``STRIX_SANDBOX_GPU=nvidia``.

    Opt-in, for hashcat. AMD and Intel GPUs go through
    ``STRIX_DOCKER_SANDBOX_DEVICES`` (``/dev/dri``, ``/dev/kfd``). Without the
    NVIDIA Container Toolkit the sandbox starts on the CPU with a warning
    instead of failing the scan.
    """
    mode = os.environ.get(_SANDBOX_GPU_ENV, "").strip().lower()
    if not mode:
        return
    if mode != "nvidia":
        logger.warning("%s=%s is not supported; use 'nvidia'", _SANDBOX_GPU_ENV, mode)
        return
    request = _nvidia_device_request(docker_client)
    if request is None:
        logger.warning(
            "%s=nvidia, but the Docker engine has no NVIDIA Container Toolkit "
            "(install it and run `nvidia-ctk runtime configure --runtime=docker`); "
            "the sandbox runs without a GPU",
            _SANDBOX_GPU_ENV,
        )
        return
    create_kwargs["device_requests"] = [*(create_kwargs.get("device_requests") or []), request]


def _apply_resource_limits(create_kwargs: dict[str, Any]) -> None:
    """Apply optional cgroup resource caps from the environment. Unset/blank
    values leave docker's default (unbounded), so this is opt-in per host."""
    mem_limit = os.environ.get("STRIX_SANDBOX_MEM_LIMIT", "").strip()
    if mem_limit:
        create_kwargs["mem_limit"] = mem_limit

    shm_size = os.environ.get("STRIX_SANDBOX_SHM_SIZE", "").strip()
    if shm_size:
        create_kwargs["shm_size"] = shm_size

    cpus = os.environ.get("STRIX_SANDBOX_CPUS", "").strip()
    if cpus:
        with contextlib.suppress(ValueError, OverflowError):
            nano_cpus = int(float(cpus) * 1_000_000_000)
            if 0 < nano_cpus <= 2**63 - 1:
                create_kwargs["nano_cpus"] = nano_cpus

    pids_limit = os.environ.get("STRIX_SANDBOX_PIDS_LIMIT", "").strip()
    if pids_limit:
        with contextlib.suppress(ValueError):
            create_kwargs["pids_limit"] = int(pids_limit)


def _apply_log_limits(create_kwargs: dict[str, Any]) -> None:
    """Bound the container's json-file log so a runaway process in the sandbox
    (e.g. a tool that busy-loops writing to stdout) cannot fill the host disk
    and take the Docker daemon down with it.

    Unlike the cgroup caps above, this defaults **on** — docker's own default
    is an unbounded json-file, which is unsafe for an autonomous agent that
    executes arbitrary commands. ``max-file`` rotation means the on-disk cap is
    ``max-size * max-file``. Set ``STRIX_SANDBOX_LOG_MAX_SIZE`` to ``0``/``off``
    to opt back out to docker's default."""
    max_size = os.environ.get("STRIX_SANDBOX_LOG_MAX_SIZE", "50m").strip()
    if max_size.lower() in ("0", "off", "none", "unlimited"):
        return
    max_file = os.environ.get("STRIX_SANDBOX_LOG_MAX_FILE", "3").strip() or "3"
    create_kwargs["log_config"] = LogConfig(
        type=LogConfig.types.JSON,
        config={"max-size": max_size, "max-file": max_file},
    )


def _apply_run_labels(create_kwargs: dict[str, Any]) -> None:
    run_id = os.getenv("STRIX_RUN_ID")
    if not run_id:
        return
    labels = create_kwargs.setdefault("labels", {})
    if not isinstance(labels, dict):
        return
    labels["strix-run-id"] = run_id
    run_type = os.getenv("STRIX_RUN_TYPE")
    if run_type:
        labels["strix-run-type"] = run_type


@contextlib.contextmanager
def _connection_errors() -> Iterator[None]:
    """The named pipes of Windows have errors of their own."""
    try:
        yield
    except OSError:
        raise
    except Exception as exc:
        raise ConnectionError(str(exc)) from exc


class ProgramChannel:
    """The input and output of a program that runs in the sandbox. Its methods block."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._socket = stream.raw_sock
        self._kind = 0
        self._left = 0  # bytes of the frame that is being read
        self.errors = b""

    def send(self, data: bytes, seconds: float) -> None:
        self._socket.settimeout(seconds)
        with _connection_errors():
            self._socket.sendall(data)

    def receive(self, seconds: float) -> bytes:
        """The next piece of its output, or nothing after its end."""
        deadline = time.monotonic() + seconds
        head = b""
        while True:
            if self._left:
                piece = self._read(min(self._left, 1 << 20), deadline)
                self._left -= len(piece)
                if self._kind == 1 or not piece:
                    return piece
                self.errors = (self.errors + piece)[-4096:]
                continue
            # Docker's frame: 1 for output or 2 for errors, then the length.
            piece = self._read(8 - len(head), deadline)
            if not piece:
                return b""
            head += piece
            if len(head) == 8:
                self._kind, self._left, head = head[0], int.from_bytes(head[4:]), b""

    def _read(self, count: int, deadline: float) -> bytes:
        # A program that writes a byte now and then must not extend its time.
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self._socket.settimeout(left)
        with _connection_errors():
            if type(self._socket).__name__ != "NpipeSocket":
                return bytes(self._socket.recv(count))
            buffer = bytearray(count)  # recv of a named pipe of Windows knows no timeout
            return bytes(buffer[: self._socket.recv_into(buffer)])

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._stream.close()


async def open_channel(session: Any, *command: str) -> ProgramChannel:
    """Start ``command`` in the sandbox of ``session`` and talk with it."""
    if isinstance(session, DeferredSandboxSession):
        session = await session.resolve()
    while not isinstance(session, StrixDockerSandboxSession):
        session = session._inner
    return await asyncio.to_thread(session.start_program, command)


class StrixDockerSandboxSession(DockerSandboxSession):
    sandbox_network: str = ""

    def start_program(self, command: tuple[str, ...]) -> ProgramChannel:
        client = self._container.client
        assert client is not None
        started = client.api.exec_create(self._container.id, list(command), stdin=True)
        return ProgramChannel(self._start_exec_socket(api=client.api, exec_id=started["Id"]))

    async def _exec_run(
        self,
        *,
        cmd: list[str],
        workdir: str | None,
        user: str | None,
        timeout: float | None,
        command_for_errors: tuple[str | Path, ...],
        kill_on_timeout: bool,
    ) -> ExecResult:
        """End a timed-out command with ``timeout`` instead of the SDK's cleanup.

        The SDK runs ``pkill -f`` with the command line as a regular expression,
        so a script containing ``||`` matches every process in the sandbox.
        """
        if kill_on_timeout and timeout is not None:
            cmd = ["timeout", "-k", "5", str(math.ceil(timeout) + 1), *cmd]
        return await super()._exec_run(
            cmd=cmd,
            workdir=workdir,
            user=user,
            timeout=timeout,
            command_for_errors=command_for_errors,
            kill_on_timeout=False,
        )

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        if not self.sandbox_network:
            return await super()._resolve_exposed_port(port)
        try:
            self._container.reload()
        except docker_errors.APIError as e:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_reload_failed",
                    "network": self.sandbox_network,
                },
                cause=e,
            ) from e

        attrs = getattr(self._container, "attrs", {}) or {}
        networks = attrs.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(self.sandbox_network) or {}
        ip = endpoint.get("IPAddress") or endpoint.get("GlobalIPv6Address")
        if not isinstance(ip, str) or not ip:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_not_on_network",
                    "network": self.sandbox_network,
                },
            )
        host = f"[{ip}]" if ":" in ip else ip
        return ExposedPortEndpoint(host=host, port=port, tls=False)


class StrixDockerSandboxClient(DockerSandboxClient):
    # Host directories to bind-mount into the container, set by the docker
    # backend before ``create()``. Each item is ``{source, target, read_only}``.
    strix_bind_mounts: list[dict[str, Any]] | None = None

    async def _create_container(
        self,
        image: str,
        *,
        manifest: Manifest | None = None,
        exposed_ports: tuple[int, ...] = (),
        session_id: uuid.UUID | None = None,
    ) -> Container:
        # ----- BEGIN VERBATIM COPY of DockerSandboxClient._create_container -----
        # SDK ref: src/agents/sandbox/sandboxes/docker.py:1434-1477 (v0.14.6).
        if not self.image_exists(image):
            repo, tag = parse_repository_tag(image)
            self.docker_client.images.pull(repo, tag=tag or None, all_tags=False)

        assert self.image_exists(image)
        environment: dict[str, str] | None = None
        if manifest:
            environment = await manifest.environment.resolve()
        # Strix delta from the SDK body: drop ``entrypoint`` override and
        # supply ``tail -f /dev/null`` as ``command`` so the image's
        # ENTRYPOINT (``docker-entrypoint.sh``) runs setup, then ``exec
        # "$@"`` becomes ``exec tail -f /dev/null`` for the keep-alive.
        # Without this, the proxy and the in-container CA trust never get
        # initialized.
        create_kwargs: dict[str, Any] = {
            "image": image,
            "detach": True,
            "command": ["tail", "-f", "/dev/null"],
            "environment": environment,
        }
        if manifest is not None:
            docker_mounts = _build_docker_volume_mounts(
                manifest,
                session_id=session_id,
            )
            if docker_mounts:
                create_kwargs["mounts"] = docker_mounts
            if _manifest_requires_fuse(manifest):
                create_kwargs.update(
                    devices=["/dev/fuse"],
                    cap_add=["SYS_ADMIN"],
                    security_opt=["apparmor:unconfined"],
                )
            elif _manifest_requires_sys_admin(manifest):
                create_kwargs.update(
                    cap_add=["SYS_ADMIN"],
                    security_opt=["apparmor:unconfined"],
                )
        if exposed_ports:
            create_kwargs["ports"] = {
                _docker_port_key(port): ("127.0.0.1", None) for port in exposed_ports
            }
        # ----- END VERBATIM COPY -----

        # Strix injections — append, don't overwrite, so FUSE/SYS_ADMIN survives.
        cap_add = create_kwargs.setdefault("cap_add", [])
        if not isinstance(cap_add, list):
            cap_add = list(cap_add)
            create_kwargs["cap_add"] = cap_add
        for cap in ("NET_ADMIN", "NET_RAW"):
            if cap not in cap_add:
                cap_add.append(cap)

        extra_hosts = create_kwargs.setdefault("extra_hosts", {})
        extra_hosts["host.docker.internal"] = "host-gateway"

        _apply_sandbox_network(create_kwargs)
        _apply_sandbox_devices(create_kwargs)
        _apply_hard_scope(create_kwargs)
        _apply_sandbox_gpu(create_kwargs, self.docker_client)
        _apply_resource_limits(create_kwargs)
        # An init as PID 1 reaps orphans; without one they stay zombies until
        # the container's process limit is reached and nothing can fork.
        create_kwargs["init"] = True
        _apply_log_limits(create_kwargs)
        _apply_run_labels(create_kwargs)

        # Strix injection: local source trees, sorted shallowest-first so a
        # nested spec lands on top of the tree it covers.
        bind_mounts = self.strix_bind_mounts or ()
        if bind_mounts:
            mounts = create_kwargs.setdefault("mounts", [])
            for spec in sorted(bind_mounts, key=lambda s: str(s["target"]).count("/")):
                mounts.append(
                    DockerSDKMount(
                        target=spec["target"],
                        source=spec["source"],
                        type="bind",
                        read_only=spec.get("read_only", False),
                    )
                )

        logger.debug(
            "Creating sandbox container: image=%s caps=%s exposed_ports=%s",
            image,
            cap_add,
            list(exposed_ports),
        )
        container = self.docker_client.containers.create(**create_kwargs)
        logger.info(
            "Sandbox container created: id=%s image=%s",
            container.short_id if hasattr(container, "short_id") else "?",
            image,
        )
        return container

    async def create(self, **kwargs: Any) -> SandboxSession:
        session = await super().create(**kwargs)
        state = getattr(session._inner, "state", None)  # pyright: ignore[reportPrivateUsage]
        container_id = getattr(state, "container_id", None)
        image = str(getattr(state, "image", "") or "")
        if container_id and scan_scope() is not None:
            try:
                await asyncio.to_thread(
                    _start_scope_warden, self.docker_client, container_id, image
                )
            except BaseException:
                await self.delete(session)
                raise
        network = _sandbox_network()
        inner = session._inner
        if isinstance(inner, DockerSandboxSession):
            inner.__class__ = StrixDockerSandboxSession
            cast("StrixDockerSandboxSession", inner).sandbox_network = network or ""
        return session

    async def delete(self, session: SandboxSession) -> SandboxSession:
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
        if container_id:
            # Best-effort kill: NotFound/APIError cover a gone or unhappy
            # container. RequestException covers a torn-down daemon socket —
            # containers.get() -> inspect_container raises requests'
            # ConnectionError, which is a sibling of docker.errors.APIError
            # under requests.RequestException (not a subclass), so it escapes
            # an APIError-only suppress and surfaces a full traceback even
            # though this teardown is meant to be best-effort.
            with contextlib.suppress(
                docker_errors.NotFound, docker_errors.APIError, RequestException
            ):
                self.docker_client.containers.get(container_id).kill()
            for warden in scope_warden.wardens_for(self.docker_client, container_id):
                scope_warden.stop_warden(warden)
        return await super().delete(session)
