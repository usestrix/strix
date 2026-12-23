"""Builds the default sandbox image on this computer.

amberowl publishes no image: the upstream image contains Caido, which may not be
passed on without permission. Docker loads the upstream image from its publisher and
adds the tools of ``containers/Dockerfile.fork`` here (ADR-0031).
"""

from __future__ import annotations

import io
import logging
import os
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

from docker.errors import ImageNotFound  # type: ignore[import-untyped, unused-ignore]

from strix.config.settings import RuntimeSettings


logger = logging.getLogger(__name__)

DEFAULT_IMAGE: str = RuntimeSettings.model_fields["image"].default

# Files of this package that Dockerfile.fork copies into the image.
SHARED_MODULES = (
    "tools/proxy/caido_api.py",
    "core/scope_policy.py",
    "core/secrets_vault.py",
)

# Names of the same image while it was published (up to 1.49.0).
_FORMER_NAMES = (
    "ghcr.io/jakobkretz/amberowl-sandbox",
    "ghcr.io/jakobkretz/strix-sandbox",
)
# Docker keeps no tag for an image that it pulled by digest.
_FORMER_DIGESTS = {
    "1.4.2-fork.3": "sha256:92df0c832768f44aec07a727911252521a8a341507f877283df7ee1d453f65c6",
}

_PACKAGE = Path(__file__).resolve().parents[1]


class SandboxImageError(RuntimeError):
    """The sandbox image could not be built."""


def find_former_image(client: Any, image: str) -> str | None:
    """The same version of the default image under a name it was downloaded with."""
    if image != DEFAULT_IMAGE:
        return None
    tag = image.rpartition(":")[2]
    candidates = [f"{name}:{tag}" for name in _FORMER_NAMES]
    if digest := _FORMER_DIGESTS.get(tag):
        candidates += [f"{name}@{digest}" for name in _FORMER_NAMES]
    for former in candidates:
        try:
            client.images.get(former)
        except ImageNotFound:
            continue
        return former
    return None


def build_files() -> dict[str, bytes]:
    """The files Dockerfile.fork needs, from a wheel or from a checkout."""
    containers = _PACKAGE / "containers"
    if not containers.is_dir():
        containers = _PACKAGE.parent / "containers"
    if not (containers / "Dockerfile.fork").is_file():
        raise SandboxImageError(f"Dockerfile.fork is missing in {containers}")
    files = {f"containers/{path.name}": path for path in containers.iterdir() if path.is_file()}
    files |= {f"strix/{module}": _PACKAGE / module for module in SHARED_MODULES}
    # git on Windows may have written CRLF, which breaks the scripts in the image.
    return {name: path.read_bytes().replace(b"\r\n", b"\n") for name, path in sorted(files.items())}


def _build_context() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in build_files().items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            entry.mode = 0o755 if name.endswith(".sh") else 0o644
            archive.addfile(entry, io.BytesIO(content))
    return buffer.getvalue()


def build_sandbox_image(image: str) -> None:
    """Build ``image`` with the docker command, which shows its own progress.

    Not with the Docker SDK: it has no BuildKit, which Dockerfile.fork needs. The files
    go through stdin, because Docker from a snap cannot read the temporary folder.
    """
    docker = shutil.which("docker")
    if docker is None:
        raise SandboxImageError("the docker command was not found")
    environment = {**os.environ, "DOCKER_BUILDKIT": "1"}
    # The SDK, which starts the sandbox, does not read it: build where the scan will look.
    environment.pop("DOCKER_CONTEXT", None)
    logger.info("Building sandbox image %s", image)
    result = subprocess.run(  # noqa: S603 - fixed command, resolved docker binary
        [docker, "build", "--load", "-f", "containers/Dockerfile.fork", "-t", image, "-"],
        input=_build_context(),
        env=environment,
        check=False,
    )
    if result.returncode != 0:
        raise SandboxImageError(
            f"docker build ended with exit code {result.returncode}, see its messages above. "
            "It needs buildx: check with `docker buildx version`."
        )
