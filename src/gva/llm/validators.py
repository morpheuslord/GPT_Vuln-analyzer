"""Checks every claim a model makes before GVA accepts it.

A claim is rejected (``ModelRetry`` with the list of problems) when it cites evidence that is
not in the pack, names a CVE/CWE/CPE/ATT&CK/GHSA identifier found in neither the pack nor
intel, names a real (non-placeholder) host outside the scope, recommends deprecated advice,
or carries shell-like command text. A ``DISPUTE`` must cite facts that exist; ``ADD`` and
``REFINE`` must carry a claim. A claim with no evidence refs is allowed but later kept as a
hypothesis.

Owned by Foundation Task 8.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from gva.core.evidence import EvidencePack
    from gva.core.findings import BlindAnalysis, Claim, Reconciliation
    from gva.intel.lookup import IntelLookup
    from gva.intel.standards import Standards
    from gva.scope import ScopeGuard


class ClaimValidator:
    """Validates model output against one evidence pack, the scope, the standards table and intel."""

    # Identifiers a model may only repeat, never invent.
    IDENTIFIER_PATTERNS: ClassVar[dict[str, re.Pattern[str]]] = {
        "cve": re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
        "cwe": re.compile(r"CWE-\d+", re.IGNORECASE),
        "cpe": re.compile(r"cpe:2\.3:[^\s]+", re.IGNORECASE),
        "attack": re.compile(r"\bT\d{4}(\.\d{3})?\b"),
        "ghsa": re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}"),
    }

    def __init__(self, pack: EvidencePack, guard: ScopeGuard, standards: Standards, intel: IntelLookup) -> None:
        raise NotImplementedError("Task 8")

    def check_claim(self, claim: Claim) -> list[str]:
        """Every problem with one claim, as human-readable lines. Empty means the claim is fine."""
        raise NotImplementedError("Task 8")

    def validate_blind(self, out: BlindAnalysis) -> BlindAnalysis:
        """Output validator for the blind agent. Raises ``ModelRetry`` listing the problems."""
        raise NotImplementedError("Task 8")

    def validate_reconcile(self, out: Reconciliation) -> Reconciliation:
        """Output validator for the reconcile agent. Raises ``ModelRetry`` listing the problems."""
        raise NotImplementedError("Task 8")
