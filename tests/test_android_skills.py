"""Android static-analysis guidance tests (no Docker, LLM, or APK parsing)."""

from __future__ import annotations

import pytest

from strix import skills


@pytest.fixture(autouse=True)
def isolate_skills(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(skills.SKILLS_DIR_ENV, "")
    monkeypatch.setattr(skills, "_EXTRA_SKILL_DIRS", [])


def test_android_skills_discover_and_load() -> None:
    assert skills.validate_requested_skills(["android_static", "tooling/jadx"]) is None
    loaded = skills.load_skills(["android_static", "jadx"])
    assert "# Android APK Static Security Review" in loaded["android_static"]
    assert "# JADX CLI Playbook" in loaded["jadx"]
    assert not loaded["jadx"].startswith("---")
