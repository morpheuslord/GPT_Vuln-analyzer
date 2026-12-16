"""What the model may see for a hashes run: counts, scheme names and line numbers, nothing else."""

from __future__ import annotations

import re
from typing import Any

from gva.core.evidence import DeterministicReport, Fact

SAFE_TEXT = re.compile(r"[A-Za-z0-9_ .:+/-]{0,80}")
LONG_HEX = re.compile(r"[0-9a-fA-F]{24,}")


class HashEvidenceBuilder:
    """A last line of defence: facts are rebuilt from an allow-list of keys and value shapes.

    The report is already built without hashes, passwords or usernames. This filter makes sure
    that stays true even if a later change adds a field: unknown keys are dropped, strings
    must be short and plain, and anything that looks like a digest is removed.
    """

    ALLOWED_KEYS = frozenset(
        {"file", "rule", "scheme", "params", "count", "lines", "more", "entries", "recognised", "unrecognised",
         "locked", "passwords_rated", "schemes", "largest_group", "audited", "cracked", "tried", "score_counts",
         "nist_rule_counts"}
    )  # fmt: skip

    def sanitise(self, report: DeterministicReport) -> DeterministicReport:
        facts = [fact.model_copy(update={"value": self._clean_fact(fact), "raw_span": None}) for fact in report.facts]
        return report.model_copy(update={"facts": facts})

    def _clean_fact(self, fact: Fact) -> Any:
        if not isinstance(fact.value, dict):
            return {}
        return {k: self._clean(v) for k, v in fact.value.items() if k in self.ALLOWED_KEYS}

    def _clean(self, value: Any) -> Any:
        if isinstance(value, bool | int | float) or value is None:
            return value
        if isinstance(value, str):
            return value if SAFE_TEXT.fullmatch(value) and not LONG_HEX.search(value) else ""
        if isinstance(value, list):
            return [self._clean(v) for v in value[:100]]
        if isinstance(value, dict):
            return {str(k)[:40]: self._clean(v) for k, v in list(value.items())[:100]}
        return ""
