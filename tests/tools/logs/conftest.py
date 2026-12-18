"""Paths to the log fixtures and a quarantine stand-in."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "logs"


@pytest.fixture
def fx() -> Path:
    return FIXTURES


class FakeQuarantine:
    """Swaps IPs for placeholders and records what it was given, like the real one would."""

    def __init__(self) -> None:
        self.mapping: dict[str, str] = {}
        self.untrusted_seen: dict[str, str] = {}

    def _swap(self, text: str) -> str:
        def sub(m: re.Match[str]) -> str:
            return self.mapping.setdefault(m.group(0), f"«ip:{len(self.mapping) + 1}»")

        return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", sub, text)

    def build(self, report, untrusted, instructions):  # type: ignore[no-untyped-def]
        from gva.core.evidence import EvidencePack, Fact

        self.untrusted_seen.update(untrusted)
        facts = [
            Fact(**{**f.model_dump(), "value": self._swap(json.dumps(f.value)), "subject": self._swap(f.subject)})
            for f in report.facts
        ]
        pack = EvidencePack(
            tool=report.tool, subject=report.subject, facts=facts,
            spans={k: self._swap(v) for k, v in untrusted.items()},
            pseudonyms={v: k for k, v in self.mapping.items()}, instructions=instructions,
        )  # fmt: skip
        return pack, []
