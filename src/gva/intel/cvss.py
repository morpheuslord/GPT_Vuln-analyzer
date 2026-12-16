"""CVSS scoring from vectors: 3.0, 3.1 and 4.0.

Scores are always computed here, in code. A model (or a feed) may supply a vector; the number
comes from the formulas. Parsing is strict: unknown, duplicate or missing metrics are errors,
so a hostile or garbled vector can never produce a plausible-looking score.
"""

from __future__ import annotations

import math
from typing import ClassVar, Literal

from pydantic import BaseModel

MAX_VECTOR_LENGTH = 600
Severity = Literal["none", "low", "medium", "high", "critical"]


def severity_for(score: float) -> Severity:
    """The qualitative rating bands shared by CVSS 3.x and 4.0."""
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


class CvssResult(BaseModel):
    """A computed score. ``temporal`` and ``environmental`` are None when no such metrics were given."""

    version: str
    base: float
    severity: Severity
    temporal: float | None = None
    environmental: float | None = None
    vector: str


class CvssVector:
    """A parsed, validated CVSS vector string."""

    # Allowed values per metric, per version family. 3.0 and 3.1 share metric sets.
    METRICS: ClassVar[dict[str, dict[str, tuple[str, ...]]]] = {
        "3": {
            "AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "PR": ("N", "L", "H"), "UI": ("N", "R"),
            "S": ("U", "C"), "C": ("H", "L", "N"), "I": ("H", "L", "N"), "A": ("H", "L", "N"),
            "E": ("X", "U", "P", "F", "H"), "RL": ("X", "O", "T", "W", "U"), "RC": ("X", "U", "R", "C"),
            "CR": ("X", "L", "M", "H"), "IR": ("X", "L", "M", "H"), "AR": ("X", "L", "M", "H"),
            "MAV": ("X", "N", "A", "L", "P"), "MAC": ("X", "L", "H"), "MPR": ("X", "N", "L", "H"),
            "MUI": ("X", "N", "R"), "MS": ("X", "U", "C"),
            "MC": ("X", "N", "L", "H"), "MI": ("X", "N", "L", "H"), "MA": ("X", "N", "L", "H"),
        },
        "4": {
            "AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "AT": ("N", "P"), "PR": ("N", "L", "H"),
            "UI": ("N", "P", "A"), "VC": ("H", "L", "N"), "VI": ("H", "L", "N"), "VA": ("H", "L", "N"),
            "SC": ("H", "L", "N"), "SI": ("H", "L", "N"), "SA": ("H", "L", "N"),
            "E": ("X", "A", "P", "U"),
            "CR": ("X", "H", "M", "L"), "IR": ("X", "H", "M", "L"), "AR": ("X", "H", "M", "L"),
            "MAV": ("X", "N", "A", "L", "P"), "MAC": ("X", "L", "H"), "MAT": ("X", "N", "P"),
            "MPR": ("X", "N", "L", "H"), "MUI": ("X", "N", "P", "A"),
            "MVC": ("X", "H", "L", "N"), "MVI": ("X", "H", "L", "N"), "MVA": ("X", "H", "L", "N"),
            "MSC": ("X", "H", "L", "N"), "MSI": ("X", "S", "H", "L", "N"), "MSA": ("X", "S", "H", "L", "N"),
            "S": ("X", "N", "P"), "AU": ("X", "N", "Y"), "R": ("X", "A", "U", "I"), "V": ("X", "D", "C"),
            "RE": ("X", "L", "M", "H"), "U": ("X", "Clear", "Green", "Amber", "Red"),
        },
    }
    BASE: ClassVar[dict[str, tuple[str, ...]]] = {
        "3": ("AV", "AC", "PR", "UI", "S", "C", "I", "A"),
        "4": ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"),
    }

    def __init__(self, version: str, metrics: dict[str, str], text: str) -> None:
        self.version = version
        self.metrics = metrics
        self.text = text

    @classmethod
    def parse(cls, text: str) -> CvssVector:
        """Parse ``CVSS:3.1/AV:N/...``. Raises ``ValueError`` on anything malformed."""
        if not isinstance(text, str) or len(text) > MAX_VECTOR_LENGTH:
            raise ValueError("vector is not a string of reasonable length")
        prefix, _, rest = text.partition("/")
        version = prefix.removeprefix("CVSS:") if prefix.startswith("CVSS:") else ""
        if version not in ("3.0", "3.1", "4.0"):
            raise ValueError("vector must start with CVSS:3.0/, CVSS:3.1/ or CVSS:4.0/")
        family = version[0]
        allowed = cls.METRICS[family]
        metrics: dict[str, str] = {}
        for part in rest.split("/"):
            name, sep, value = part.partition(":")
            if not sep or name not in allowed:
                raise ValueError(f"unknown or malformed metric {part[:20]!r}")
            if name in metrics:
                raise ValueError(f"duplicate metric {name}")
            if value not in allowed[name]:
                raise ValueError(f"invalid value for {name}")
            metrics[name] = value
        missing = [m for m in cls.BASE[family] if m not in metrics]
        if missing:
            raise ValueError(f"missing base metrics: {', '.join(missing)}")
        return cls(version, metrics, text)

    def get(self, name: str, default: str = "X") -> str:
        return self.metrics.get(name, default)

    def modified(self, base_name: str, mod_name: str) -> str:
        """The environmental override for a base metric, or the base value when not modified."""
        override = self.metrics.get(mod_name, "X")
        return self.metrics[base_name] if override == "X" else override


class Cvss3Calculator:
    """CVSS 3.0 and 3.1 base, temporal and environmental scores (FIRST specification)."""

    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC = {"L": 0.77, "H": 0.44}
    PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
    PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
    UI = {"N": 0.85, "R": 0.62}
    CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
    EXPLOIT = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
    REMEDIATION = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
    CONFIDENCE = {"X": 1.0, "U": 0.92, "R": 0.96, "C": 1.0}
    REQUIREMENT = {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5}
    TEMPORAL_KEYS = ("E", "RL", "RC")
    ENV_KEYS = ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA")

    @staticmethod
    def roundup(value: float, version: str) -> float:
        """Round up to one decimal. 3.1 uses integer maths to dodge float noise; 3.0 used ceil."""
        if version == "3.0":
            return math.ceil(value * 10) / 10
        as_int = round(value * 100000)
        if as_int % 10000 == 0:
            return as_int / 100000.0
        return (math.floor(as_int / 10000) + 1) / 10.0

    def score(self, vector: CvssVector) -> CvssResult:
        v = vector.version
        base = self._score(vector, modified=False)
        temporal = None
        if any(vector.get(k) != "X" for k in self.TEMPORAL_KEYS):
            temporal = self.roundup(base * self._temporal_factor(vector), v)
        environmental = None
        if any(vector.get(k) != "X" for k in self.ENV_KEYS):
            environmental = self._score(vector, modified=True)
        return CvssResult(
            version=v,
            base=base,
            severity=severity_for(base),
            temporal=temporal,
            environmental=environmental,
            vector=vector.text,
        )

    def _temporal_factor(self, vec: CvssVector) -> float:
        return self.EXPLOIT[vec.get("E")] * self.REMEDIATION[vec.get("RL")] * self.CONFIDENCE[vec.get("RC")]

    def _score(self, vec: CvssVector, modified: bool) -> float:
        """Base score, or the environmental score when ``modified`` (which also applies temporal)."""
        v = vec.version
        pick = vec.modified if modified else (lambda base, _mod: vec.metrics[base])
        scope = pick("S", "MS")
        pr_table = self.PR_CHANGED if scope == "C" else self.PR_UNCHANGED
        exploitability = (
            8.22
            * self.AV[pick("AV", "MAV")]
            * self.AC[pick("AC", "MAC")]
            * pr_table[pick("PR", "MPR")]
            * self.UI[pick("UI", "MUI")]
        )
        c, i, a = (self.CIA[pick(n, m)] for n, m in (("C", "MC"), ("I", "MI"), ("A", "MA")))
        if modified:
            iss = min(
                1 - (1 - self.REQUIREMENT[vec.get("CR")] * c) * (1 - self.REQUIREMENT[vec.get("IR")] * i)
                * (1 - self.REQUIREMENT[vec.get("AR")] * a),
                0.915,
            )
        else:
            iss = 1 - (1 - c) * (1 - i) * (1 - a)
        if scope == "U":
            impact = 6.42 * iss
        elif modified and v == "3.1":
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss * 0.9731 - 0.02) ** 13
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        if impact <= 0:
            return 0.0
        total = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
        score = self.roundup(min(total, 10), v)
        if modified:
            score = self.roundup(score * self._temporal_factor(vec), v)
        return score
