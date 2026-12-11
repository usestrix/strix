"""Non-Latin finding text must survive into the PDF report.

The report is drawn with the standard Type1 faces, which encode WinAnsi only, so
Cyrillic, Greek and CJK text used to reach the page as filled squares and left
the text layer unreadable. These tests read the text layer back with pypdf.
"""

from __future__ import annotations

import json
from io import BytesIO
from typing import TYPE_CHECKING, Any

import pytest
from pypdf import PdfReader

from strix.interface.viewer import report_pdf
from strix.interface.viewer.report_pdf import generate_report_pdf


if TYPE_CHECKING:
    from pathlib import Path


_CYRILLIC = "Обход аутентификации"
_JAPANESE = "認証バイパス"
_MIXED = "Prefix Обход 認証 suffix"
_HAVE_UNICODE_FONT = "normal" in report_pdf._register_fallback_fonts()
_needs_unicode_font = pytest.mark.skipif(
    not _HAVE_UNICODE_FONT,
    reason="no system Unicode face with Cyrillic coverage on this machine",
)


def _make_run(
    base: Path,
    summary: str,
    title: str,
    description: str,
    *,
    target: str = "https://пример.рф",
    endpoint: str = "/вход",
) -> Path:
    run_dir = base / "strix_runs" / "nonlatin"
    run_dir.mkdir(parents=True)
    record = {
        "run_name": "nonlatin",
        "targets_info": [{"original": "https://example.com"}],
        "scan_mode": "deep",
        "status": "completed",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:00:00Z",
        "scan_results": {"executive_summary": summary},
    }
    (run_dir / "run.json").write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    vulnerabilities: list[dict[str, Any]] = [
        {
            "id": "vuln-1",
            "title": title,
            "severity": "HIGH",
            "cvss": 8.1,
            "description": description,
            "target": target,
            "endpoint": endpoint,
            "method": "POST",
        },
    ]
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps(vulnerabilities, ensure_ascii=False), encoding="utf-8"
    )
    return run_dir


def _text_layer(pdf_bytes: bytes) -> str:
    reader = PdfReader(BytesIO(pdf_bytes))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


@_needs_unicode_font
def test_cyrillic_and_japanese_text_reaches_the_text_layer(tmp_path: Path) -> None:
    """The characters a finding was written in come back out of the PDF."""
    run_dir = _make_run(
        tmp_path,
        summary="Краткое описание: найдена уязвимость. 日本語のテキスト。",
        title=_CYRILLIC,
        description=f"Описание уязвимости. {_JAPANESE}",
    )

    text = _text_layer(generate_report_pdf(run_dir))

    assert "Краткое описание" in text
    assert "уязвимость" in text
    assert _CYRILLIC in text
    assert _JAPANESE in text
    assert "пример.рф" in text
    assert "вход" in text
    # The old output replaced every one of these with a filled square.
    assert "\u25a0" not in text


def test_cjk_text_reaches_the_text_layer_without_a_system_font(tmp_path: Path) -> None:
    """CJK rides on reportlab's CID font, so it needs no face from the machine."""
    run_dir = _make_run(
        tmp_path,
        summary="日本語のテキスト。",
        title=_JAPANESE,
        description="説明文。",
    )

    text = _text_layer(generate_report_pdf(run_dir))

    assert _JAPANESE in text
    assert "\u25a0" not in text


@_needs_unicode_font
def test_a_mixed_script_field_keeps_every_part(tmp_path: Path) -> None:
    """One string that changes script twice keeps all three of its parts."""
    run_dir = _make_run(tmp_path, summary=_MIXED, title="Mixed", description=_MIXED)

    text = _text_layer(generate_report_pdf(run_dir))

    assert "Prefix" in text
    assert "Обход" in text
    assert "認証" in text
    assert "suffix" in text


def test_ascii_text_layer_is_byte_for_byte_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ASCII output is identical with the fallbacks on and off, byte for byte."""
    run_dir = _make_run(
        tmp_path,
        summary="The login form accepts a crafted token.",
        title="Authentication bypass",
        description="A token signed with an empty key is accepted.",
        target="https://example.com",
        endpoint="/login",
    )

    with_fallbacks = _text_layer(generate_report_pdf(run_dir)).encode()

    # The pre-change behaviour: escape everything and wrap nothing.
    monkeypatch.setattr(report_pdf, "_register_fallback_fonts", frozenset)
    without_fallbacks = _text_layer(generate_report_pdf(run_dir)).encode()

    assert without_fallbacks.isascii()
    assert with_fallbacks == without_fallbacks


def test_the_base_face_keeps_the_characters_it_can_draw() -> None:
    """Latin-1 text is not wrapped: only what the base face cannot draw is."""
    styles = report_pdf._register_fallback_fonts()

    assert report_pdf._face_for_char("A", report_pdf._SANS, styles) is None
    assert report_pdf._face_for_char("é", report_pdf._SANS, styles) is None
    assert report_pdf._face_for_char("“", report_pdf._SANS, styles) is None
    assert report_pdf._face_for_char("認", report_pdf._SANS, styles) == report_pdf._CJK
    if _HAVE_UNICODE_FONT:
        assert report_pdf._face_for_char("\u041e", report_pdf._SANS, styles) == (
            "UnicodeFallback-normal"
        )
        assert report_pdf._face_for_char("\u041e", report_pdf._SANS_BOLD, styles) == (
            "UnicodeFallback-bold"
        )
