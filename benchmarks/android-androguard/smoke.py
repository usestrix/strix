"""Operator-only no-network smoke: APK metadata, app DEX coverage and reconstruction."""
# Standalone sandbox script, not an importable namespace package.
# ruff: noqa: INP001

import importlib.metadata
import json
import time
from pathlib import Path

from androguard import Application


start = time.monotonic()
app = Application("/input.apk")
out = Path("/output")
summary = app.summary()
(out / "AndroidManifest.xml").write_text(app.get_manifest_xml())
challenge_classes = [
    name for name in app.class_names if name.startswith("Linfosecadventures/allsafe/challenges/")
]
n = app.decompile_apk_to_dir(out / "decompiled", only_package="infosecadventures.allsafe")
methods = list(
    app.iter_methods(class_pattern="infosecadventures/allsafe/challenges", with_code=True)
)
instructions = list(app.iter_disassembly(methods[0])) if methods else []
sources = list((out / "decompiled").rglob("*.java"))
result = {
    "version": importlib.metadata.version("androguard"),
    "summary": summary,
    "app_challenge_classes": len(challenge_classes),
    "app_challenge_methods_with_code": len(methods),
    "classes_written": n,
    "java_files": len(sources),
    "disassembled_first_method_instructions": len(instructions),
    "wall_seconds": round(time.monotonic() - start, 2),
    "coverage_note": (
        "Class emission and disassembly smoke are not proof of accurate Java reconstruction "
        "or runtime exploitability."
    ),
}
(out / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps(result, indent=2))  # noqa: T201
if len(challenge_classes) < 10 or n < 10 or not instructions:
    raise SystemExit("Insufficient APK/DEX infrastructure coverage; do not launch model trial")
