"""The versioned standards table: deprecated-advice deny-list, known RFCs and known headers.

Claim validators use it to stop a model recommending things like enabling TLS 1.0, RC4,
``X-XSS-Protection: 1`` or ``alg: none``. A deny rule only fires when a recommending verb
(enable, use, allow, set, add, keep, prefer, configure, support, switch to) appears within
six words before the pattern, so "disable TLS 1.0" is fine.

Owned by Foundation Task 7. The table itself is ``gva/data/standards.toml``.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from gva.errors import ConfigError


@dataclass(frozen=True)
class DenyRule:
    """One deny-list entry: an ID, the compiled pattern and a short explanation."""

    id: str
    pattern: re.Pattern[str]
    explain: str


class Standards:
    """The loaded standards table."""

    version: str

    # How many words before a pattern may hold the recommending verb.
    VERB_WINDOW = 6
    RECOMMENDING_VERBS = re.compile(
        r"\b(enable|use|allow|set|add|keep|prefer|configure|support|switch to)\b", re.IGNORECASE
    )

    # Words that turn a recommendation into a warning ("do not enable", "never use", "avoid").
    NEGATIONS = re.compile(r"\b(not|never|avoid|stop|disable|dont)\b|n't", re.IGNORECASE)
    # Only this many characters before a match are looked at, so huge inputs stay linear.
    LOOKBACK_CHARS = 200
    SENTENCE_END = re.compile(r"(?<=[.;!?])\s|\n")

    def __init__(
        self,
        version: str,
        rules: list[DenyRule],
        rfcs: set[int],
        headers: set[str],
    ) -> None:
        self.version = version
        self._rules = rules
        self._rfcs = rfcs
        self._headers = {h.lower() for h in headers}

    @classmethod
    def load(cls, path: Path | None = None) -> Standards:
        """Load the table. ``None`` reads the bundled ``gva/data/standards.toml`` via ``importlib.resources``."""
        try:
            if path is None:
                raw = resources.files("gva").joinpath("data", "standards.toml").read_bytes()
            else:
                raw = path.read_bytes()
            data: dict[str, Any] = tomllib.loads(raw.decode("utf-8"))
            rules = [
                DenyRule(r["id"], re.compile(r["pattern"], re.IGNORECASE), r["explain"])
                for r in data.get("deny", [])
            ]
            return cls(
                version=str(data["version"]),
                rules=rules,
                rfcs={int(n) for n in data.get("rfcs", [])},
                headers={str(h) for h in data.get("headers", [])},
            )
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError, ValueError, re.error) as exc:
            raise ConfigError(f"Cannot load standards table: {exc!r}") from exc

    def deprecated_advice(self, text: str) -> list[str]:
        """IDs of the deny rules that ``text`` recommends (for example ``["TLS-OLD", "XXSS"]``)."""
        return [rule.id for rule in self._rules if self._recommends(rule, text)]

    def _recommends(self, rule: DenyRule, text: str) -> bool:
        for match in rule.pattern.finditer(text):
            start = match.start()
            sentence = self.SENTENCE_END.split(text[max(0, start - self.LOOKBACK_CHARS) : start])[-1]
            window = " ".join(sentence.split()[-self.VERB_WINDOW :])
            if self.RECOMMENDING_VERBS.search(window) and not self.NEGATIONS.search(window):
                return True
        return False

    def known_rfc(self, number: int) -> bool:
        """True when the RFC is on the allow-list."""
        return number in self._rfcs

    def known_header(self, name: str) -> bool:
        """True when the HTTP header name (case-insensitive) is on the allow-list."""
        return name.strip().lower() in self._headers
