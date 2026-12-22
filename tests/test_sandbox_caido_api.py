"""The proxy helpers copied into the sandbox image load there without the strix package."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path


_ROOT = Path(__file__).resolve().parent.parent
_COPY = re.compile(r"^COPY --chown=\S+ ((?:strix/\S+ )+)/opt/strix-python/(\S*)$", re.MULTILINE)


def test_the_files_in_the_fork_image_import_on_their_own(tmp_path: Path) -> None:
    dockerfile = (_ROOT / "containers/Dockerfile.fork").read_text(encoding="utf-8")
    copies = _COPY.findall(dockerfile)
    assert copies
    for sources, target in copies:
        for source in sources.split():
            name = target if target.endswith(".py") else target + Path(source).name
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(_ROOT / source, tmp_path / name)

    # -I -S: neither the repository nor any installed package is importable.
    code = f"import sys; sys.path.insert(0, {str(tmp_path)!r}); import caido_api"
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, check=False
    )

    assert result.returncode == 0, result.stderr
