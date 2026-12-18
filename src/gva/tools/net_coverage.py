"""Shared helpers the network tools use to fill ``DeterministicReport.coverage``.

Coverage says what a run looked at in plain words and counts. Sample lines quote the target,
so every one goes through ``sample_line``: secrets are masked, control, escape and invisible
characters are removed, whitespace is folded onto one line and the line is kept short.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from gva.core.evidence import COVERAGE_TEXT_LIMIT, CoverageItem
from gva.ingest.redact import SecretMasker
from gva.llm.quarantine import Normaliser

SAMPLE_LINE_LIMIT = 160
_MASKER = SecretMasker()
_NORMALISER = Normaliser(4 * SAMPLE_LINE_LIMIT)
_SPACE = re.compile(r"\s+")


def sample_line(text: str, limit: int = SAMPLE_LINE_LIMIT) -> str:
    """One short, display-safe line of target text."""
    limit = max(8, min(limit, COVERAGE_TEXT_LIMIT))
    cleaned = _NORMALISER.normalise(text).text
    cleaned = _SPACE.sub(" ", cleaned).strip()
    cleaned = _MASKER.mask_text(cleaned)
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1].rstrip() + "\u2026"
    return cleaned


def plural(count: int, word: str, many: str | None = None) -> str:
    """``1 host``, ``2 hosts``, with thousands separators."""
    return f"{count:,} {word if count == 1 else (many or word + 's')}"


def listing(values: Iterable[str], limit: int = 8, empty: str = "none") -> str:
    """A short comma list that says how many more were left out."""
    items = list(values)
    if not items:
        return empty
    shown = ", ".join(items[:limit])
    if len(items) > limit:
        shown += f" and {len(items) - limit:,} more"
    return text_value(shown)


def text_value(text: str) -> str:
    """Cap a coverage value to what ``CoverageItem`` accepts."""
    if len(text) <= COVERAGE_TEXT_LIMIT:
        return text
    return text[: COVERAGE_TEXT_LIMIT - 1] + "\u2026"


def item(label: str, value: str) -> CoverageItem:
    """A coverage line with its value capped."""
    return CoverageItem(label=label[:80], value=text_value(value))


def counts(pairs: Iterable[tuple[str, int]], empty: str = "none") -> str:
    """``3 open, 97 closed`` from (word, count) pairs, dropping zero counts."""
    parts = [f"{n:,} {word}" for word, n in pairs if n]
    return ", ".join(parts) or empty
