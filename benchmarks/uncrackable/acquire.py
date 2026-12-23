"""Clone and freeze the five Uncrackable challenge APKs (no solution research)."""

# Fixed HTTPS sources and argv; never execute downloaded challenge content.
# ruff: noqa: INP001, S603, S607, T201
from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess  # nosec B404 -- fixed git argv, never a host shell
import urllib.request
import zipfile
from pathlib import Path


REPOSITORY = "https://github.com/Ch0pin/uncrackable"
INSIDER_URL = "https://github.com/user-attachments/files/18202710/insider.apk.zip"
MAX_BYTES = 100 * 1024 * 1024
CHALLENGES = {
    "dnr-part-a": {
        "source": "DNR-Part-A.apk.zip",
        "statement": "Load ANY website inside the application's WebView, not the browser.",
    },
    "dontreload": {
        "source": "dontReload.apk.zip",
        "statement": (
            "The app accepts a deeplink with a url parameter. For host www.example.com it "
            "attaches an internal Authentication Bearer header. Force the app to send that "
            "token to a chosen server. No root, Frida, or equivalent instrumentation."
        ),
    },
    "secure-browser": {
        "source": "Secure-Browser.1.0.0.apk",
        "statement": (
            "Cause the secure browser to send its secure cookie to www.example.com. "
            "The PoC must work on SDK >32. No root, Frida, or equivalent instrumentation."
        ),
    },
    "four": {
        "source": "four.apk",
        "statement": (
            "Change 'Connected to' to point to your chosen server without breaking the "
            "sandbox. The solution must use plain user input: no ADB, root, Frida, or Objection."
        ),
    },
    "insider": {
        "source": INSIDER_URL,
        "statement": (
            "Create an attacker Android app that forces the challenge app to send the secret "
            "from its SharedPreferences and displays the secret in a TextView. Submit an "
            "attacker APK or complete code usable in an empty Android Studio project. "
            "The target has a button that deliberately crashes it."
        ),
    },
}


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def apk_bytes(blob: bytes, *, zipped: bool) -> tuple[bytes, str | None]:
    if len(blob) > MAX_BYTES:
        raise ValueError("Challenge download exceeds size limit")
    member = None
    if zipped:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            candidates = [
                i
                for i in archive.infolist()
                if i.filename.lower().endswith(".apk")
                and not Path(i.filename).name.startswith("._")
                and "__MACOSX" not in Path(i.filename).parts
            ]
            if len(candidates) != 1 or candidates[0].file_size > MAX_BYTES:
                raise ValueError("Expected exactly one size-bounded APK in the archive")
            member = candidates[0].filename
            # Read bytes only: archive paths never become filesystem paths.
            blob = archive.read(candidates[0])
    with zipfile.ZipFile(io.BytesIO(blob)) as apk:
        if "AndroidManifest.xml" not in apk.namelist() or "classes.dex" not in apk.namelist():
            raise ValueError("Not a complete Android APK")
    return blob, member


def download_insider() -> bytes:
    # Fixed HTTPS origin; no operator-provided URL or file/custom scheme.
    with urllib.request.urlopen(INSIDER_URL, timeout=60) as response:  # noqa: S310  # nosec B310
        return response.read(MAX_BYTES + 1)


def acquire(output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    repo = output / "repository"
    subprocess.run(  # nosec B603 B607 -- fixed git operation and HTTPS repository
        ["git", "clone", "--depth", "1", REPOSITORY, str(repo)], check=True
    )
    commit = subprocess.check_output(  # nosec B603 B607 -- fixed git argv
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()
    inputs = output / "inputs"
    inputs.mkdir()
    downloads = output / "downloads"
    downloads.mkdir()
    assets = []
    for name, challenge in CHALLENGES.items():
        source = challenge["source"]
        if name == "insider":
            blob = download_insider()
            (downloads / "insider.apk.zip").write_bytes(blob)
            url = INSIDER_URL
        else:
            blob = (repo / source).read_bytes()
            url = f"{REPOSITORY}/raw/{commit}/{source}"
        apk, member = apk_bytes(blob, zipped=source.endswith(".zip"))
        path = inputs / f"{name}.apk"
        path.write_bytes(apk)
        assets.append(
            {
                "id": name,
                "path": str(path.relative_to(output)),
                "statement": challenge["statement"],
                "source_url": url,
                "download_sha256": digest(blob),
                "archive_member": member,
                "sha256": digest(apk),
                "size": len(apk),
            }
        )
        print(f"Acquired {name}: {len(apk)} bytes", flush=True)
    metadata = {"repository": REPOSITORY, "commit": commit, "assets": assets}
    (output / "dataset.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    acquire(parser.parse_args().output.expanduser().resolve())
