"""Deterministic severity for a group. Message text never moves it."""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.tools.logs.grouping import ActionGroup


class SeverityVerdict(BaseModel):
    severity: Severity
    reason: str
    # Borderline groups are the only ones a model is asked to adjudicate.
    borderline: bool = False


class SeverityPolicy:
    """A fixed table over counted facts: IDS severity, failed-login volume, privilege use."""

    EVE: ClassVar[dict[int, Severity]] = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}
    FAILURES_MEDIUM = 10
    FAILURES_HIGH = 100

    def score(self, group: ActionGroup) -> SeverityVerdict:
        failures = group.categories.get("auth_failure", 0)
        candidates: list[tuple[Severity, str, bool]] = []
        if group.top_sev_hint is not None:
            candidates.append(
                (self.EVE.get(group.top_sev_hint, Severity.INFO), f"IDS alert severity {group.top_sev_hint}", False)
            )
        if failures >= self.FAILURES_HIGH:
            candidates.append((Severity.HIGH, f"{failures} failed logins in one window", False))
        elif failures >= self.FAILURES_MEDIUM:
            candidates.append((Severity.MEDIUM, f"{failures} failed logins in one window", True))
        if group.success_after_failure and failures >= self.FAILURES_MEDIUM:
            candidates.append((Severity.HIGH, "successful login after a burst of failures", False))
        if group.categories.get("privilege"):
            candidates.append((Severity.MEDIUM, "privilege-related activity", True))
        if not candidates:
            only_unseen = group.unseen > 0 and not group.categories
            return SeverityVerdict(severity=Severity.INFO, reason="no deterministic signal", borderline=only_unseen)
        top = max(candidates, key=lambda c: c[0])
        return SeverityVerdict(severity=top[0], reason=top[1], borderline=top[2] and top[0] == Severity.MEDIUM)
