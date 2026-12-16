"""SARIF 2.1.0 report for code-scanning dashboards.

One ``run`` with ``tool.driver.name = "GVA"``; rules from ``rule_id`` (LLM-only findings use
``GVA-LLM``); ``level`` is ``error`` for critical/high, ``warning`` for medium and ``note``
for low/info; ``properties`` carry ``state``, ``origin`` and ``fingerprint``;
``partialFingerprints["gvaFingerprint/v1"]``; ``baselineState`` from the diff
(``new``, ``unchanged``, ``absent``).

Owned by Foundation Task 11.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class SarifWriter(ReportWriter):
    """SARIF 2.1.0 output that validates against the official schema."""

    format = "sarif"
    extension = "sarif"

    def render(self, result: RunResult, diff: Diff | None) -> str:
        raise NotImplementedError("Task 11")
