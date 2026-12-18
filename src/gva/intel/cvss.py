"""CVSS scoring from vectors: 3.0, 3.1 and 4.0.

Scores are always computed here, in code. A model (or a feed) may supply a vector; the number
comes from the formulas. Parsing is strict: unknown, duplicate or missing metrics are errors,
so a hostile or garbled vector can never produce a plausible-looking score.
"""

from __future__ import annotations

import itertools
import json
import math
from importlib.resources import files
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
            "AV": ("N", "A", "L", "P"),
            "AC": ("L", "H"),
            "PR": ("N", "L", "H"),
            "UI": ("N", "R"),
            "S": ("U", "C"),
            "C": ("H", "L", "N"),
            "I": ("H", "L", "N"),
            "A": ("H", "L", "N"),
            "E": ("X", "U", "P", "F", "H"),
            "RL": ("X", "O", "T", "W", "U"),
            "RC": ("X", "U", "R", "C"),
            "CR": ("X", "L", "M", "H"),
            "IR": ("X", "L", "M", "H"),
            "AR": ("X", "L", "M", "H"),
            "MAV": ("X", "N", "A", "L", "P"),
            "MAC": ("X", "L", "H"),
            "MPR": ("X", "N", "L", "H"),
            "MUI": ("X", "N", "R"),
            "MS": ("X", "U", "C"),
            "MC": ("X", "N", "L", "H"),
            "MI": ("X", "N", "L", "H"),
            "MA": ("X", "N", "L", "H"),
        },
        "4": {
            "AV": ("N", "A", "L", "P"),
            "AC": ("L", "H"),
            "AT": ("N", "P"),
            "PR": ("N", "L", "H"),
            "UI": ("N", "P", "A"),
            "VC": ("H", "L", "N"),
            "VI": ("H", "L", "N"),
            "VA": ("H", "L", "N"),
            "SC": ("H", "L", "N"),
            "SI": ("H", "L", "N"),
            "SA": ("H", "L", "N"),
            "E": ("X", "A", "P", "U"),
            "CR": ("X", "H", "M", "L"),
            "IR": ("X", "H", "M", "L"),
            "AR": ("X", "H", "M", "L"),
            "MAV": ("X", "N", "A", "L", "P"),
            "MAC": ("X", "L", "H"),
            "MAT": ("X", "N", "P"),
            "MPR": ("X", "N", "L", "H"),
            "MUI": ("X", "N", "P", "A"),
            "MVC": ("X", "H", "L", "N"),
            "MVI": ("X", "H", "L", "N"),
            "MVA": ("X", "H", "L", "N"),
            "MSC": ("X", "H", "L", "N"),
            "MSI": ("X", "S", "H", "L", "N"),
            "MSA": ("X", "S", "H", "L", "N"),
            "S": ("X", "N", "P"),
            "AU": ("X", "N", "Y"),
            "R": ("X", "A", "U", "I"),
            "V": ("X", "D", "C"),
            "RE": ("X", "L", "M", "H"),
            "U": ("X", "Clear", "Green", "Amber", "Red"),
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

    AV: ClassVar[dict[str, float]] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC: ClassVar[dict[str, float]] = {"L": 0.77, "H": 0.44}
    PR_UNCHANGED: ClassVar[dict[str, float]] = {"N": 0.85, "L": 0.62, "H": 0.27}
    PR_CHANGED: ClassVar[dict[str, float]] = {"N": 0.85, "L": 0.68, "H": 0.5}
    UI: ClassVar[dict[str, float]] = {"N": 0.85, "R": 0.62}
    CIA: ClassVar[dict[str, float]] = {"H": 0.56, "L": 0.22, "N": 0.0}
    EXPLOIT: ClassVar[dict[str, float]] = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
    REMEDIATION: ClassVar[dict[str, float]] = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
    CONFIDENCE: ClassVar[dict[str, float]] = {"X": 1.0, "U": 0.92, "R": 0.96, "C": 1.0}
    REQUIREMENT: ClassVar[dict[str, float]] = {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5}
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
                1
                - (1 - self.REQUIREMENT[vec.get("CR")] * c)
                * (1 - self.REQUIREMENT[vec.get("IR")] * i)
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


class Cvss4Calculator:
    """CVSS 4.0 scores: macrovector lookup plus severity-distance interpolation (FIRST algorithm).

    The lookup table is FIRST's reference data (BSD-2-Clause), kept in ``data/cvss4_lookup.json``.
    """

    # Severity level of each metric value; larger means less severe for the "distance" maths.
    LEVELS: ClassVar[dict[str, dict[str, float]]] = {
        "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
        "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
        "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
        "AC": {"L": 0.0, "H": 0.1},
        "AT": {"N": 0.0, "P": 0.1},
        "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
        "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
        "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
        "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
        "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
        "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
        "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
        "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
        "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
    }
    # Highest-severity vectors of each equivalence class, as published by FIRST.
    MAX_EQ1: ClassVar[dict[int, list[str]]] = {
        0: ["AV:N/PR:N/UI:N"],
        1: ["AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"],
        2: ["AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"],
    }
    MAX_EQ2: ClassVar[dict[int, list[str]]] = {0: ["AC:L/AT:N"], 1: ["AC:H/AT:N", "AC:L/AT:P"]}
    MAX_EQ3_EQ6: ClassVar[dict[tuple[int, int], list[str]]] = {
        (0, 0): ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"],
        (0, 1): ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"],
        (1, 0): ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"],
        (1, 1): [
            "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H",
            "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M",
            "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M",
            "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H",
            "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M",
        ],
        (2, 1): ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"],
    }
    MAX_EQ4: ClassVar[dict[int, list[str]]] = {0: ["SC:H/SI:S/SA:S"], 1: ["SC:H/SI:H/SA:H"], 2: ["SC:L/SI:L/SA:L"]}
    MAX_EQ5: ClassVar[dict[int, list[str]]] = {0: ["E:A"], 1: ["E:P"], 2: ["E:U"]}
    # How far (in 0.1 steps) the least severe member of each class is from its maximum.
    SEVERITY_STEPS: ClassVar[dict[str, dict[int, int]]] = {
        "eq1": {0: 1, 1: 4, 2: 5},
        "eq2": {0: 1, 1: 2},
        "eq4": {0: 6, 1: 5, 2: 4},
    }
    SEVERITY_STEPS_EQ3_EQ6: ClassVar[dict[tuple[int, int], int]] = {
        (0, 0): 7,
        (0, 1): 6,
        (1, 0): 8,
        (1, 1): 8,
        (2, 1): 10,
    }
    STEP = 0.1
    IMPACT_METRICS = ("VC", "VI", "VA", "SC", "SI", "SA")
    ENV_KEYS = ("CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA")

    def __init__(self) -> None:
        raw = json.loads(files("gva.intel").joinpath("data/cvss4_lookup.json").read_text(encoding="utf-8"))
        self.table: dict[str, float] = raw["table"]

    # ---- metric helpers -----------------------------------------------------------------

    @staticmethod
    def effective(metrics: dict[str, str], name: str) -> str:
        """The value a metric has after environmental overrides and the spec's defaults."""
        override = metrics.get("M" + name, "X")
        if override != "X":
            return override
        if name in ("CR", "IR", "AR"):
            value = metrics.get(name, "X")
            return "H" if value == "X" else value
        if name == "E":
            value = metrics.get("E", "X")
            return "A" if value == "X" else value
        return metrics[name]

    def macrovector(self, metrics: dict[str, str]) -> tuple[int, int, int, int, int, int]:
        m = {name: self.effective(metrics, name) for name in (*self.LEVELS, "AC", "E")}
        if m["AV"] == "N" and m["PR"] == "N" and m["UI"] == "N":
            eq1 = 0
        elif (m["AV"] == "N" or m["PR"] == "N" or m["UI"] == "N") and m["AV"] != "P":
            eq1 = 1
        else:
            eq1 = 2
        eq2 = 0 if m["AC"] == "L" and m["AT"] == "N" else 1
        if m["VC"] == "H" and m["VI"] == "H":
            eq3 = 0
        elif "H" in (m["VC"], m["VI"], m["VA"]):
            eq3 = 1
        else:
            eq3 = 2
        if m["SI"] == "S" or m["SA"] == "S":
            eq4 = 0
        elif "H" in (m["SC"], m["SI"], m["SA"]):
            eq4 = 1
        else:
            eq4 = 2
        eq5 = {"A": 0, "P": 1, "U": 2}[m["E"]]
        confidentiality = m["CR"] == "H" and m["VC"] == "H"
        integrity = m["IR"] == "H" and m["VI"] == "H"
        availability = m["AR"] == "H" and m["VA"] == "H"
        eq6 = 0 if confidentiality or integrity or availability else 1
        return eq1, eq2, eq3, eq4, eq5, eq6

    def _lookup(self, eq: tuple[int, ...]) -> float | None:
        return self.table.get("".join(str(n) for n in eq))

    # ---- scoring --------------------------------------------------------------------------

    def _score(self, metrics: dict[str, str]) -> float:
        if all(self.effective(metrics, name) == "N" for name in self.IMPACT_METRICS):
            return 0.0
        eq1, eq2, eq3, eq4, eq5, eq6 = macro = self.macrovector(metrics)
        value = self._lookup(macro)
        if value is None:
            raise ValueError("vector has no macrovector entry")
        deltas = {
            "eq1": self._delta(value, (eq1 + 1, eq2, eq3, eq4, eq5, eq6)),
            "eq2": self._delta(value, (eq1, eq2 + 1, eq3, eq4, eq5, eq6)),
            "eq3eq6": self._eq3_eq6_delta(value, macro),
            "eq4": self._delta(value, (eq1, eq2, eq3, eq4 + 1, eq5, eq6)),
            "eq5": self._delta(value, (eq1, eq2, eq3, eq4, eq5 + 1, eq6)),
        }
        distances = self._distances(metrics, macro)
        if distances is None:
            return value
        steps = {
            "eq1": self.SEVERITY_STEPS["eq1"][eq1],
            "eq2": self.SEVERITY_STEPS["eq2"][eq2],
            "eq3eq6": self.SEVERITY_STEPS_EQ3_EQ6[(eq3, eq6)],
            "eq4": self.SEVERITY_STEPS["eq4"][eq4],
        }
        normalised: list[float] = []
        for name, delta in deltas.items():
            if delta is None:
                continue
            # EQ5 never moves the score within its macrovector (its distance is always zero).
            fraction = 0.0 if name == "eq5" else distances[name] / (steps[name] * self.STEP)
            normalised.append(delta * fraction)
        mean = sum(normalised) / len(normalised) if normalised else 0.0
        final = min(max(value - mean, 0.0), 10.0)
        # Round half up after a tiny nudge, exactly like FIRST's roundToDecimalPlaces (epsilon 1e-6).
        return math.floor((final + 1e-6) * 10 + 0.5) / 10

    def _delta(self, value: float, lower: tuple[int, ...]) -> float | None:
        score = self._lookup(lower)
        return None if score is None else value - score

    def _eq3_eq6_delta(self, value: float, macro: tuple[int, ...]) -> float | None:
        eq1, eq2, eq3, eq4, eq5, eq6 = macro
        if (eq3, eq6) in ((1, 1), (0, 1)):
            lowers = [(eq1, eq2, eq3 + 1, eq4, eq5, eq6)]
        elif (eq3, eq6) == (1, 0):
            lowers = [(eq1, eq2, eq3, eq4, eq5, eq6 + 1)]
        elif (eq3, eq6) == (0, 0):
            lowers = [(eq1, eq2, eq3, eq4, eq5, eq6 + 1), (eq1, eq2, eq3 + 1, eq4, eq5, eq6)]
        else:
            return None
        found = [s for s in (self._lookup(low) for low in lowers) if s is not None]
        return None if not found else value - max(found)

    def _distances(self, metrics: dict[str, str], macro: tuple[int, ...]) -> dict[str, float] | None:
        """Distance from the input to the first highest-severity vector of its macrovector that dominates it."""
        eq1, eq2, eq3, eq4, eq5, eq6 = macro
        pools = (
            self.MAX_EQ1[eq1],
            self.MAX_EQ2[eq2],
            self.MAX_EQ3_EQ6[(eq3, eq6)],
            self.MAX_EQ4[eq4],
            self.MAX_EQ5[eq5],
        )
        values = {name: self.effective(metrics, name) for name in self.LEVELS}
        for combo in itertools.product(*pools):
            top = dict(pair.split(":") for part in combo for pair in part.split("/"))
            gaps = {name: self.LEVELS[name][values[name]] - self.LEVELS[name][top[name]] for name in self.LEVELS}
            if any(gap < -1e-9 for gap in gaps.values()):
                continue
            return {
                "eq1": gaps["AV"] + gaps["PR"] + gaps["UI"],
                "eq2": gaps["AC"] + gaps["AT"],
                "eq3eq6": gaps["VC"] + gaps["VI"] + gaps["VA"] + gaps["CR"] + gaps["IR"] + gaps["AR"],
                "eq4": gaps["SC"] + gaps["SI"] + gaps["SA"],
            }
        return None

    def score(self, vector: CvssVector) -> CvssResult:
        """Base score, plus the threat-adjusted and fully environmental scores when those metrics are present."""
        full = dict(vector.metrics)
        base_only = {k: v for k, v in full.items() if k != "E" and k not in self.ENV_KEYS}
        base = self._score(base_only)
        temporal = None
        if full.get("E", "X") != "X":
            temporal = self._score({**base_only, "E": full["E"]})
        environmental = None
        if any(full.get(k, "X") != "X" for k in self.ENV_KEYS):
            environmental = self._score(full)
        return CvssResult(
            version="4.0",
            base=base,
            severity=severity_for(base),
            temporal=temporal,
            environmental=environmental,
            vector=vector.text,
        )


class CvssScorer:
    """One entry point: hand it a vector string, get a computed score for any supported version."""

    def __init__(self) -> None:
        self.v3 = Cvss3Calculator()
        self.v4 = Cvss4Calculator()

    def score(self, text: str) -> CvssResult:
        """Parse and score. Raises ``ValueError`` for anything that is not a valid CVSS vector."""
        vector = CvssVector.parse(text)
        return self.v4.score(vector) if vector.version == "4.0" else self.v3.score(vector)
