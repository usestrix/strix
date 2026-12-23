"""Inspect the exact APK staged for the run using Android SDK tools."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from strix.android.static import Stage, manifest, network_config


MAX_APK = 512 * 1024 * 1024


def snapshot(source: Path, dest: Path) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as src, dest.open("xb") as dst:
        while chunk := src.read(1024 * 1024):
            if dst.tell() + len(chunk) > MAX_APK:
                raise ValueError("APK exceeds 512 MiB limit")
            dst.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()


def sdk_tool(name: str) -> str:
    if executable := shutil.which(name):
        return executable
    root = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if root:
        directory = "cmdline-tools" if name == "apkanalyzer" else "build-tools"
        suffix = (
            ".bat" if os.name == "nt" and name != "aapt2" else ".exe" if os.name == "nt" else ""
        )
        relative = f"bin/{name}{suffix}" if name == "apkanalyzer" else name + suffix
        paths = (Path(root) / directory).glob(f"*/{relative}")

        def version(p: Path) -> tuple[bool, tuple[int, ...]]:
            return "latest" in p.parts, tuple(
                map(int, re.findall(r"\d+", str(p.relative_to(root))))
            )

        for candidate in sorted(paths, key=version, reverse=True):
            if candidate.is_file():
                return str(candidate)
    raise ValueError(
        f"Missing {name}: install Android SDK Command-line Tools and Build Tools; "
        "set ANDROID_HOME or PATH."
    )


def sdk(name: str, *args: str) -> str:
    try:
        proc = subprocess.run([sdk_tool(name), *args], capture_output=True, timeout=60, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"{name} could not finish: {exc}") from exc
    if proc.returncode:
        detail = (proc.stderr or proc.stdout).decode(errors="replace").strip()[:600]
        raise ValueError(f"{name} exited {proc.returncode}: {detail}")
    return proc.stdout.decode("utf-8")


def resource_files(apk: Path, reference: str, names: set[str]) -> list[str]:
    # apkanalyzer frequently prints @ref/0xNN rather than an @xml/name. Use the
    # compiled resource table, including qualified/renamed files, not a filename guess.
    resource = reference.removeprefix("@ref/").removeprefix("@")
    selected = False
    files: set[str] = set()
    for line in sdk("aapt2", "dump", "resources", str(apk)).splitlines():
        if match := re.match(r"\s*resource (0x[0-9a-fA-F]+) (\S+)", line):
            selected = resource in match.groups()
        elif selected and (match := re.search(r"\(file\) (\S+)", line)) and match[1] in names:
            files.add(match[1])
    if not files:
        raise ValueError(f"Could not resolve network security resource {reference}")
    return sorted(files)


def signer_digests(signing: str) -> list[str]:
    # apksigner labels signers "Signer #1", "Signer (minSdkVersion=...)" or, from
    # build-tools 37, "V3.0 Signer:". Source stamp certificates are not APK signers.
    digests = re.findall(
        r"^(?!Source Stamp)(?:V[\d.]+ )?Signer\b.*certificate SHA-256 digest: ([0-9a-f]{64})$",
        signing,
        re.M,
    )
    return list(dict.fromkeys(digests))


def inspect_apk(apk: Path, stage: Stage) -> None:
    try:
        with ZipFile(apk) as archive:
            members = archive.infolist()
            if len(members) > 100_000 or sum(m.file_size for m in members) > 2 * 1024**3:
                raise ValueError("APK exceeds expanded archive inspection limits")
            entries = archive.namelist()
            names = set(entries)
            if "AndroidManifest.xml" not in names or len(names) != len(entries):
                raise ValueError("APK must contain AndroidManifest.xml and unique ZIP entries")
            stage.metadata["abis"] = sorted(
                {p.split("/")[1] for p in names if re.fullmatch(r"lib/[^/]+/[^/]+\.so", p)}
            )
    except BadZipFile as exc:
        raise ValueError("Invalid APK ZIP archive") from exc

    decoded = sdk("apkanalyzer", "manifest", "print", str(apk))
    config = manifest(stage, "AndroidManifest.xml", decoded.encode(), packaged=True)
    if config:
        try:
            for path in resource_files(apk, config, names):
                text = sdk("apkanalyzer", "resources", "xml", "--file", path, str(apk))
                network_config(stage, path, text.encode(), packaged=True)
        except ValueError as exc:
            stage.errors.append(str(exc))
    stage.metadata["signature_verified"] = False
    signing = sdk("apksigner", "verify", "--verbose", "--print-certs", str(apk))
    stage.metadata.update(
        signature_verified=True,
        signing_schemes=re.findall(r"^Verified using (v[\d.]+) scheme .*: true$", signing, re.M),
        signer_sha256=signer_digests(signing),
    )
