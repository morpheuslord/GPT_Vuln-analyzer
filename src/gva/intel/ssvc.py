"""CISA SSVC decision tree, computed in code.

The table in ``data/ssvc_cisa.csv`` is the CISA decision tree published in the CERT/CC SSVC
repository (``cisa_coordinator_2_0_3``). Inputs come from deterministic signals; a language model
may only fill a Technical Impact or Automatable value that would otherwise be a conservative guess,
and never touches Exploitation.
"""

from __future__ import annotations

import csv
import io
from enum import StrEnum
from importlib.resources import files
from itertools import product
from typing import Any

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.intel.cvss import CvssVector


class Exploitation(StrEnum):
    NONE = "none"
    POC = "public poc"
    ACTIVE = "active"


class Automatable(StrEnum):
    NO = "no"
    YES = "yes"


class TechnicalImpact(StrEnum):
    PARTIAL = "partial"
    TOTAL = "total"


class MissionWellbeing(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


OUTCOMES = {"track": "Track", "track*": "Track*", "attend": "Attend", "act": "Act"}
# The values a model may propose; Exploitation is deliberately absent.
PROPOSABLE = {"technical_impact": TechnicalImpact, "automatable": Automatable}


class SsvcInputs(BaseModel):
    """The four decision points. ``assumed`` lists values that were guessed, ``proposed`` those a model suggested."""

    exploitation: Exploitation
    automatable: Automatable
    technical_impact: TechnicalImpact
    mission_wellbeing: MissionWellbeing
    assumed: list[str] = []
    proposed: list[str] = []


class SsvcDecision(BaseModel):
    outcome: str
    severity: Severity
    inputs: SsvcInputs
    rationale: list[str]


class SsvcTree:
    """The decision table plus the rules that turn evidence into its inputs."""

    def __init__(self, table: dict[tuple[str, str, str, str], str]) -> None:
        enums = (Exploitation, Automatable, TechnicalImpact, MissionWellbeing)
        expected = set(product(*(tuple(e.value for e in enum) for enum in enums)))
        if set(table) != expected or any(v not in OUTCOMES for v in table.values()):
            raise ValueError("SSVC table must cover every input combination exactly once with a known outcome")
        self.table = table

    @classmethod
    def load(cls) -> SsvcTree:
        text = files("gva.intel").joinpath("data/ssvc_cisa.csv").read_text(encoding="utf-8")
        table: dict[tuple[str, str, str, str], str] = {}
        for row in csv.DictReader(io.StringIO(text)):
            key = (row["exploitation"], row["automatable"], row["technical_impact"], row["mission_wellbeing"])
            if key in table:
                raise ValueError(f"duplicate SSVC row {key}")
            table[key] = row["outcome"]
        return cls(table)

    # ---- decision ---------------------------------------------------------------------

    def decide(self, inputs: SsvcInputs) -> SsvcDecision:
        key = (
            inputs.exploitation.value,
            inputs.automatable.value,
            inputs.technical_impact.value,
            inputs.mission_wellbeing.value,
        )
        outcome = OUTCOMES[self.table[key]]
        labels = ("exploitation", "automatable", "technical impact", "mission")
        rationale = [f"{name}={value}" for name, value in zip(labels, key, strict=True)]
        if inputs.assumed:
            rationale.append("assumed (no evidence): " + ", ".join(inputs.assumed))
        if inputs.proposed:
            rationale.append("proposed by a model, unverified: " + ", ".join(inputs.proposed))
        return SsvcDecision(outcome=outcome, severity=Severity.from_ssvc(outcome), inputs=inputs, rationale=rationale)

    # ---- deriving the inputs --------------------------------------------------------------

    @staticmethod
    def derive_exploitation(
        kev: bool | None, exploit_refs: int, epss: float | None, epss_poc_threshold: float = 0.5
    ) -> tuple[Exploitation, str]:
        """KEV wins over everything; a public exploit reference or a high EPSS gives ``public poc``."""
        if kev:
            return Exploitation.ACTIVE, "on the CISA KEV list"
        if exploit_refs > 0:
            return Exploitation.POC, f"{exploit_refs} public exploit reference(s)"
        if epss is not None and epss >= epss_poc_threshold:
            return Exploitation.POC, f"epss-inferred (EPSS {epss:.3f} >= {epss_poc_threshold})"
        if kev is None and epss is None:
            return Exploitation.NONE, "no exploitation data available (unknown, not evidence of safety)"
        return Exploitation.NONE, "no KEV entry, no public exploit reference, EPSS below threshold"

    @staticmethod
    def technical_impact_from_vector(vector: CvssVector) -> TechnicalImpact:
        """Total when both confidentiality and integrity impact are High, otherwise partial."""
        names = ("VC", "VI") if vector.version == "4.0" else ("C", "I")
        return TechnicalImpact.TOTAL if all(vector.metrics[n] == "H" for n in names) else TechnicalImpact.PARTIAL

    @staticmethod
    def automatable_from_vector(vector: CvssVector) -> Automatable:
        """Yes when the vulnerability is reachable over the network with no privileges or interaction."""
        m = vector.metrics
        easy = m["AV"] == "N" and m["AC"] == "L" and m["PR"] == "N" and m["UI"] == "N"
        if vector.version == "4.0":
            easy = easy and m["AT"] == "N"
        return Automatable.YES if easy else Automatable.NO

    @staticmethod
    def conservative_inputs(**known: Any) -> SsvcInputs:
        """Fill any missing decision point with the higher-risk guess and record that it was assumed."""
        defaults = {
            "exploitation": Exploitation.NONE,
            "automatable": Automatable.YES,
            "technical_impact": TechnicalImpact.TOTAL,
            "mission_wellbeing": MissionWellbeing.MEDIUM,
        }
        unknown = set(known) - set(defaults)
        if unknown:
            raise ValueError(f"unknown decision point(s): {sorted(unknown)}")
        values = {name: (known.get(name) or default) for name, default in defaults.items()}
        assumed = [name for name in defaults if known.get(name) is None]
        return SsvcInputs(**values, assumed=assumed)

    @staticmethod
    def merge_proposal(base: SsvcInputs, proposal: dict[str, str], evidence: bool) -> SsvcInputs:
        """Accept a model's Technical Impact or Automatable only where the value was a guess and evidence backs it."""
        if not evidence:
            return base
        updates: dict[str, Any] = {}
        assumed, proposed = list(base.assumed), list(base.proposed)
        for name, enum in PROPOSABLE.items():
            raw = proposal.get(name)
            if name not in assumed or not isinstance(raw, str):
                continue
            try:
                updates[name] = enum(raw.strip().lower())
            except ValueError:
                continue
            assumed.remove(name)
            proposed.append(name)
        return base.model_copy(update={**updates, "assumed": assumed, "proposed": proposed})
