"""Scoring defaults for findings that carry no CVE.

A deterministic rule such as "HSTS missing" has no KEV entry, no EPSS score and no NVD vector, yet it
still needs a priority. ``RuleScoring`` looks the finding up by rule id, then by CWE, then falls back
to a generic entry, and says which level each value came from. Values from this table are defaults,
never evidence: the score tool lists every one of them as assumed.
"""

from __future__ import annotations

import re
import tomllib
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from gva.errors import ConfigError
from gva.intel.cvss import CvssVector
from gva.intel.ssvc import Automatable, Exploitation, TechnicalImpact

CWE_SHAPE = re.compile(r"CWE-[0-9]{1,5}")
CweId = Annotated[str, Field(pattern=r"^CWE-[0-9]{1,5}$")]
Level = Literal["rule", "cwe", "generic"]
MAX_DEFAULTS_BYTES = 1_000_000


class DefaultsEntry(BaseModel):
    """One row of the defaults table. Every field is optional; unknown keys are a mistake."""

    model_config = ConfigDict(extra="forbid")

    cwe: CweId | None = None
    exploitation: Exploitation | None = None
    automatable: Automatable | None = None
    technical_impact: TechnicalImpact | None = None
    cvss4_vector: str | None = None

    @field_validator("cvss4_vector")
    @classmethod
    def _must_be_cvss4(cls, value: str | None) -> str | None:
        if value is not None and CvssVector.parse(value).version != "4.0":
            raise ValueError("cvss4_vector must be a CVSS 4.0 vector")
        return value


class ScoringDefaults(DefaultsEntry):
    """The merged answer for one finding. ``origins`` says which level gave each field."""

    source: Level
    origins: dict[str, Level] = {}


class DefaultsFile(BaseModel):
    """The whole TOML file."""

    model_config = ConfigDict(extra="forbid")

    generic: DefaultsEntry = DefaultsEntry()
    cwe: dict[CweId, DefaultsEntry] = {}
    rule: dict[Annotated[str, Field(min_length=1, max_length=120)], DefaultsEntry] = {}


class RuleScoring:
    """Defaults by rule id, then CWE, then generic, merged field by field."""

    FIELDS: ClassVar[tuple[str, ...]] = ("cwe", "exploitation", "automatable", "technical_impact", "cvss4_vector")

    def __init__(self, table: DefaultsFile) -> None:
        self.table = table

    @classmethod
    def load(cls, path: Path | None = None) -> RuleScoring:
        """Read the shipped table, or ``path`` instead. A bad file raises ``ConfigError`` naming the problem."""
        try:
            if path is None:
                text = files("gva.tools.scoring").joinpath("rule_defaults.toml").read_text(encoding="utf-8")
            else:
                if path.stat().st_size > MAX_DEFAULTS_BYTES:
                    raise ConfigError(f"scoring defaults file {path} is too large")
                text = path.read_text(encoding="utf-8")
            data: dict[str, Any] = tomllib.loads(text)
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"cannot read scoring defaults: {type(exc).__name__}: {exc}") from None
        try:
            return cls(DefaultsFile.model_validate(data))
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                for e in exc.errors(include_input=False, include_url=False)
            )
            raise ConfigError(f"invalid scoring defaults: {problems}") from None

    def lookup(self, rule_id: str | None, cwe: str | None) -> ScoringDefaults:
        """Merge the rule entry, the CWE entry (the rule's CWE wins over the finding's) and the generic entry."""
        levels: list[tuple[Level, DefaultsEntry]] = []
        rule_entry = self.table.rule.get(rule_id) if rule_id else None
        if rule_entry is not None:
            levels.append(("rule", rule_entry))
        wanted_cwe = (rule_entry.cwe if rule_entry and rule_entry.cwe else None) or (cwe or "").strip().upper()
        cwe_entry = self.table.cwe.get(wanted_cwe) if wanted_cwe else None
        if cwe_entry is not None:
            levels.append(("cwe", cwe_entry))
        levels.append(("generic", self.table.generic))

        values: dict[str, Any] = {}
        origins: dict[str, Level] = {}
        for level, entry in levels:
            for name in self.FIELDS:
                value = getattr(entry, name)
                if value is not None and name not in values:
                    values[name] = value
                    origins[name] = level
        if "cwe" not in values and CWE_SHAPE.fullmatch(wanted_cwe):
            values["cwe"] = wanted_cwe
        return ScoringDefaults(**values, source=levels[0][0], origins=origins)

