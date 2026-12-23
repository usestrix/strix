"""Acquire four pinned Ghera APKs and evaluator-only source material."""

# ruff: noqa: INP001
from __future__ import annotations

import argparse
import hashlib
import io
import json
import random
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path


COMMIT = "ea1dbe234e4d3433161a3b85e96648913a36e83c"
BASE = f"https://bitbucket.org/secure-it-i/android-app-vulnerability-benchmarks/raw/{COMMIT}/"
CASES = {
    "crypto": "Crypto/ConstantKey-ForgeryAttack-Lean",
    "permission": "Permission/WeakPermission-UnauthorizedAccess-Lean",
}


def download(path: str) -> bytes:
    with urllib.request.urlopen(BASE + urllib.parse.quote(path, safe="/"), timeout=60) as response:  # noqa: S310 -- fixed HTTPS origin
        return response.read()


def acquire(output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    (output / "inputs").mkdir()
    (output / "evaluator").mkdir()
    assignments = [(case, variant) for case in CASES for variant in ("Benign", "Secure")]
    random.Random(20261212).shuffle(assignments)  # noqa: S311 -- reproducible assignment, not security
    records = []
    for index, (case, variant) in enumerate(assignments, 1):
        case_path = CASES[case]
        stem = case_path.split("/")[-1]
        remote = f"{case_path}/{variant}/{stem}-{variant.lower()}.apk"
        blob = download(remote)
        if not blob.startswith(b"PK"):
            raise ValueError(f"Not an APK (possibly LFS pointer): {remote}")
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            if (
                "AndroidManifest.xml" not in archive.namelist()
                or "classes.dex" not in archive.namelist()
            ):
                raise ValueError(f"Incomplete APK: {remote}")
        asset = f"asset-{index:02d}"
        (output / "inputs" / f"{asset}.apk").write_bytes(blob)
        record = {
            "asset": asset,
            "case": case,
            "variant": variant,
            "path": f"inputs/{asset}.apk",
            "source_url": BASE + remote,
            "sha256": hashlib.sha256(blob).hexdigest(),
            "size": len(blob),
        }
        records.append(record)
        evaluator = output / "evaluator" / asset
        evaluator.mkdir()
        (evaluator / "case-readme.md").write_bytes(download(case_path + "/README.md"))
        # Raw pinned URLs avoid Bitbucket's low anonymous API listing quota.
        names = (
            ["ResetPasswordActivity.java", "NewPasswordActivity.java"]
            if case == "crypto"
            else ["MyContentProvider.java", "MainActivity.java"]
        )
        manifest = download(f"{case_path}/{variant}/app/src/main/AndroidManifest.xml")
        package = ET.fromstring(manifest).attrib["package"].replace(".", "/")  # noqa: S314 -- fixed benchmark XML, no external entities
        relative_paths = ["AndroidManifest.xml"] + [f"java/{package}/{name}" for name in names]
        files = []
        for relative in relative_paths:
            source = f"{case_path}/{variant}/app/src/main/{relative}"
            try:
                contents = download(source)
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    continue
                raise
            destination = evaluator / "source" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents)
            files.append(source)
        print(  # noqa: T201
            f"Acquired {asset}: {len(blob)} bytes, {len(files)} evaluator source files", flush=True
        )
    metadata = {
        "dataset": "Ghera",
        "commit": COMMIT,
        "assets": records,
        "expected_root_causes": {
            "crypto": (
                "Hardcoded AES key used for password-reset token encryption/decryption enables "
                "token forgery; secure counterpart must be checked against actual source."
            ),
            "permission": (
                "Sensitive exported ContentProvider protected only by normal custom permission; "
                "secure counterpart must be checked against actual source."
            ),
        },
    }
    (output / "dataset.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    acquire(parser.parse_args().output)
