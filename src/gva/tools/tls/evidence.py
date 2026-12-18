"""The evidence pack for a TLS scan: facts only, with certificate text as quarantined spans."""

from __future__ import annotations

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.tool import RawObservation
from gva.llm.quarantine import Quarantine

INSTRUCTIONS = (
    "You are reviewing a TLS scan whose checks were done by code. State the Mozilla profile name and version you "
    "compared against (they are in the facts tls.profile.name and tls.profile.version) and do not recommend any "
    "cipher suite or protocol that the profile does not list. Your scope is context: which findings matter most for "
    "what this host does, compatibility trade-offs between profiles, and how the certificate's alternative names "
    "suggest weakness spreading to other hosts. Never say a check passed if it appears in the skipped list. Do not "
    "invent versions, suite names, host names or counts; cite fact IDs."
)


class TlsEvidenceBuilder:
    """Quarantines the attacker-controlled certificate text and hands the model the facts."""

    def __init__(self, quarantine: Quarantine) -> None:
        self.quarantine = quarantine

    def build(self, report: DeterministicReport, raw: RawObservation) -> tuple[EvidencePack, list[DetFinding]]:
        """Spans are keyed by the ID of the fact that carries them (the contracts' span convention)."""
        pack, extra = self.quarantine.build(report, raw.untrusted_strings, INSTRUCTIONS)
        skipped = "; ".join(report.checks_skipped[:30])
        if skipped:
            pack.instructions += f" Checks that could not be performed: {skipped}."
        return pack, extra
