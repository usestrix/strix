from pathlib import Path
from typing import Any


def looks_like_apk(raw: str) -> bool:
    return "://" not in raw and not raw.startswith("git@") and raw.lower().endswith(".apk")


def android_targets(raw_targets: list[str], mode: str) -> list[dict[str, Any]]:
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_targets:
        path = Path(raw).expanduser()
        if looks_like_apk(raw):
            kind = "android_apk"
            if not path.is_file():
                raise ValueError(f"APK file not found: {raw}")
        elif path.is_dir():
            kind = "local_code"
        else:
            raise ValueError(f"Android input must be a local APK or source directory: {raw}")
        if kind in seen:
            raise ValueError("Supply at most one APK and one Android source directory per run.")
        seen.add(kind)
        targets.append(
            {"type": kind, "original": raw, "details": {"target_path": str(path.resolve())}}
        )
    if not seen:
        raise ValueError("Supply an APK or local Android source directory.")
    if mode == "both" and "android_apk" not in seen:
        raise ValueError(
            "Device checks require a built APK; use --android-analysis static for source only."
        )
    return targets
