#!/usr/bin/env python3
"""Write missing *.ru.md siblings for a completed Strix run (uses scan LLM settings)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from strix.report.translate import maybe_write_russian_copy, russian_markdown_path, translation_language


def main() -> int:
    parser = argparse.ArgumentParser(description="Backfill Russian markdown copies for a Strix run")
    parser.add_argument("run_dir", type=Path, help="Path to strix_runs/<run-name>")
    parser.add_argument("--force", action="store_true", help="Overwrite existing *.ru.md")
    args = parser.parse_args()
    run_dir = args.run_dir.resolve()
    if not run_dir.is_dir():
        print(f"Not a directory: {run_dir}", file=sys.stderr)
        return 1
    if translation_language() != "ru":
        print(
            "STRIX_REPORT_LANG must be 'ru' (system LANG=ru_RU.UTF-8 breaks the default).",
            file=sys.stderr,
        )
        return 1

    targets: list[Path] = []
    exec_report = run_dir / "penetration_test_report.md"
    if exec_report.is_file():
        targets.append(exec_report)
    vuln_dir = run_dir / "vulnerabilities"
    if vuln_dir.is_dir():
        targets.extend(sorted(vuln_dir.glob("vuln-*.md")))
        targets = [p for p in targets if not p.name.endswith(".ru.md")]

    if not targets:
        print("No markdown reports found.")
        return 0

    ok = 0
    for src in targets:
        dest = russian_markdown_path(src)
        if dest.exists() and not args.force:
            print(f"skip (exists): {dest.name}")
            ok += 1
            continue
        text = src.read_text(encoding="utf-8")
        print(f"translate: {src.relative_to(run_dir)} -> {dest.name} ...", flush=True)
        maybe_write_russian_copy(src, text)
        if dest.is_file() and dest.stat().st_size > 0:
            print(f"  ok ({dest.stat().st_size} bytes)")
            ok += 1
        else:
            print(f"  FAILED: {dest}", file=sys.stderr)

    print(f"done: {ok}/{len(targets)}")
    return 0 if ok == len(targets) else 1


if __name__ == "__main__":
    raise SystemExit(main())