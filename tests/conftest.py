"""Shared fixtures. Every test runs without touching real user data or provider keys."""

import os
from pathlib import Path

import pytest

PROVIDER_KEYS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "BARD_API_KEY")


@pytest.fixture(autouse=True)
def hermetic_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Point GVA at a throwaway data dir and drop every key that could reach a real provider."""
    for name in list(os.environ):
        if name in PROVIDER_KEYS or name.startswith("GVA_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("GVA_DATA_DIR", str(tmp_path / "gva-data"))


pytest_plugins = ["pytester", "tests.plugins.changed"]
