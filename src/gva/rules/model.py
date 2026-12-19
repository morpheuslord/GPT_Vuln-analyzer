"""The one shape every rule takes once it is loaded, whatever format it was written in.

A rule is a Sigma-style detection (named selections plus a ``condition``), an optional
correlation (counting, distinct counting, summing or ordering matches per group inside a time
window) and its provenance: which source it came from, under which licence, written by whom.
Loaders build these; the compiler turns them into SQL; the engine runs them and credits the author.
"""

from __future__ import annotations

import fnmatch
import re
import unicodedata
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from gva.core.evidence import Severity

__all__ = [
    "GVA_SOURCE",
    "LOCAL_SOURCE",
    "SOURCE_ID",
    "Correlation",
    "CorrelationType",
    "Escalation",
    "LoadResult",
    "LogSource",
    "Provenance",
    "RuleFormat",
    "RuleOverride",
    "RuleSkipped",
    "RuleSpec",
    "SkipReason",
    "Stage",
]

# The bundled pack and the user's own folders have fixed source ids; downloaded sources may not use them.
GVA_SOURCE = "gva"
LOCAL_SOURCE = "local"
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
MAX_TIMESPAN_S = 7 * 86_400

Stage = Literal["fetch", "extract", "parse", "map", "compile", "run"]


def clip(limit: int) -> BeforeValidator:
    """Text from a rule file is cut to ``limit`` characters (ending in an ellipsis) and control characters
    are replaced, so hostile or absurd names and messages can never make a model refuse to build."""

    def tidy(value: Any) -> Any:
        if not isinstance(value, str):
            return value
        text = "".join("\ufffd" if unicodedata.category(ch)[0] == "C" else ch for ch in value)
        return text if len(text) <= limit else text[: limit - 1] + "\u2026"

    return BeforeValidator(tidy)


class RuleFormat(StrEnum):
    """Which loader reads a rule file."""

    SIGMA = "sigma"
    NATIVE = "native"
    WAZUH_XML = "wazuh_xml"
    ELASTIC_TOML = "elastic_toml"
    MODSECURITY = "modsecurity"


class LogSource(BaseModel):
    """Sigma's log source triple. The field catalogue maps it onto GVA formats and a field map."""

    model_config = ConfigDict(frozen=True)

    product: str | None = None
    service: str | None = None
    category: str | None = None

    def label(self) -> str:
        return "/".join(part or "*" for part in (self.product, self.service, self.category))


class Provenance(BaseModel):
    """Where a rule came from, so every match can name its author, source and licence."""

    model_config = ConfigDict(frozen=True)

    source_id: str
    source_name: str
    license: str
    credit: str
    repo: str | None = None
    commit: str | None = None
    # Path of the rule file inside its source (or the local folder), for "gva rules show".
    path: str = ""
    format: RuleFormat
    # The log source its folder gives to rules that carry none (read by the Sigma loader before parsing).
    logsource: LogSource | None = None


class CorrelationType(StrEnum):
    EVENT_COUNT = "event_count"
    VALUE_COUNT = "value_count"
    VALUE_SUM = "value_sum"
    TEMPORAL = "temporal"


class Correlation(BaseModel):
    """Count (or distinct-count, or sum) matching records per group inside a sliding window.

    ``bands`` maps a severity name to the lowest value that reaches it, e.g. ``{"medium": 10,
    "high": 100}``: a group peaking at 40 is a medium hit, one below 10 is no hit at all.
    A ``temporal`` correlation needs every selection named in ``sequence`` to match inside the
    window, in that order.
    """

    model_config = ConfigDict(extra="forbid")

    type: CorrelationType
    group_by: list[str] = Field(default_factory=list, max_length=8)
    timespan_s: int = Field(ge=1, le=MAX_TIMESPAN_S)
    field: str | None = None
    bands: dict[str, int] = Field(min_length=1)
    sequence: list[str] = Field(default_factory=list, max_length=8)

    @field_validator("bands")
    @classmethod
    def _bands(cls, bands: dict[str, int]) -> dict[str, int]:
        checked: dict[str, int] = {}
        for name, threshold in bands.items():
            Severity.parse(name)
            if threshold < 1:
                raise ValueError(f"band {name!r} must be at least 1")
            checked[name.strip().lower()] = int(threshold)
        return checked

    @model_validator(mode="after")
    def _shape(self) -> Correlation:
        if self.type in (CorrelationType.VALUE_COUNT, CorrelationType.VALUE_SUM) and not self.field:
            raise ValueError(f"a {self.type.value} correlation needs a field")
        if self.type is CorrelationType.TEMPORAL and len(self.sequence) < 2:
            raise ValueError("a temporal correlation needs at least two selections in its sequence")
        return self

    def severity_for(self, value: float) -> Severity | None:
        """The highest band ``value`` reaches, or None when it reaches none."""
        reached = [Severity.parse(name) for name, threshold in self.bands.items() if value >= threshold]
        return max(reached) if reached else None


class Escalation(BaseModel):
    """Raise a hit's severity when any of its records also matches another named selection.

    Example: a web attack pattern is medium, but ``level: high`` when ``selection: succeeded``
    (a 2xx answer) matched too. The selection lives in the rule's ``detection`` but is not part
    of its ``condition``.
    """

    model_config = ConfigDict(extra="forbid")

    selection: str = Field(min_length=1, max_length=128)
    level: str

    @field_validator("level")
    @classmethod
    def _level(cls, value: str) -> str:
        Severity.parse(value)
        return value.strip().lower()


class RuleOverride(BaseModel):
    """What a user may change about a rule without editing its file."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    level: str | None = None
    bands: dict[str, int] | None = None
    timespan_s: int | None = Field(default=None, ge=1, le=MAX_TIMESPAN_S)
    group_by: list[str] | None = None

    @field_validator("level")
    @classmethod
    def _level(cls, value: str | None) -> str | None:
        if value is not None:
            Severity.parse(value)
        return value


class RuleSpec(BaseModel):
    """One loaded rule, ready for the compiler."""

    model_config = ConfigDict(extra="forbid")

    # Full id: "<source>:<upstream id>", except the GVA pack, whose ids stay bare ("GVA-ING-021").
    id: str = Field(min_length=1, max_length=200)
    local_id: str = Field(min_length=1, max_length=160)
    title: str = Field(max_length=300)
    description: str = Field(default="", max_length=4000)
    author: str = Field(default="", max_length=500)
    level: Severity
    status: str = "stable"
    logsource: LogSource
    # A Sigma detection: named selections plus a "condition" string.
    detection: dict[str, Any]
    correlation: Correlation | None = None
    # Group plain (non-correlation) matches by these fields; empty means principal, then source IP.
    subject_fields: list[str] = Field(default_factory=list, max_length=8)
    # Severity raised per hit when extra selections match too (checked in order, highest wins).
    escalations: list[Escalation] = Field(default_factory=list, max_length=16)
    # Which field map to read fields through; None lets the log source decide.
    fieldmap: str | None = None
    family: str | None = None
    tags: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    # Full id of a rule this one stands in for (a user's edited copy of an upstream rule).
    replaces: str | None = None
    provenance: Provenance

    @field_validator("detection")
    @classmethod
    def _detection(cls, detection: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(detection.get("condition"), str | list):
            raise ValueError("a detection needs a condition")
        return detection

    @model_validator(mode="after")
    def _escalations_exist(self) -> RuleSpec:
        missing = [e.selection for e in self.escalations if e.selection not in self.detection]
        if missing:
            raise ValueError(f"escalation selections not in the detection: {', '.join(missing)}")
        return self

    @staticmethod
    def full_id(source_id: str, local_id: str) -> str:
        """``("sigmahq", "abc")`` becomes ``"sigmahq:abc"``; GVA pack ids stay as they are."""
        return local_id if source_id == GVA_SOURCE else f"{source_id}:{local_id}"

    def answers_to(self) -> set[str]:
        """Every id a setting or flag may use for this rule."""
        names = {self.id}
        if self.provenance.source_id == GVA_SOURCE:
            names.add(f"{GVA_SOURCE}:{self.local_id}")
        return names

    def matches(self, pattern: str) -> bool:
        """Does a ``disabled_rules`` entry (id, glob or tag such as ``attack.t1110``) pick this rule?"""
        wanted = pattern.strip()
        if not wanted:
            return False
        names = self.answers_to()
        if wanted in names:
            return True
        lowered = wanted.lower()
        if any(tag.lower() == lowered for tag in self.tags):
            return True
        if any(ch in wanted for ch in "*?["):
            return any(fnmatch.fnmatchcase(name, wanted) for name in names)
        return False

    def with_override(self, override: RuleOverride) -> RuleSpec:
        """A copy with the user's level, bands, window or grouping applied.

        On a correlation, ``level`` alone renames the top band. ``enabled`` is the caller's job.
        """
        changes: dict[str, Any] = {}
        if override.level is not None:
            changes["level"] = Severity.parse(override.level)
        if self.correlation is not None:
            corr: dict[str, Any] = {}
            if override.bands is not None:
                corr["bands"] = override.bands
            elif override.level is not None:
                # Hits take their severity from the band name, so the new level renames the top band
                # (the one with the highest threshold); a lower band of the same name is replaced by it.
                bands = self.correlation.bands
                top = max(bands, key=lambda name: bands[name])
                new = Severity.parse(override.level).name.lower()
                corr["bands"] = {name: value for name, value in bands.items() if name not in (top, new)}
                corr["bands"][new] = bands[top]
            if override.timespan_s is not None:
                corr["timespan_s"] = override.timespan_s
            if override.group_by is not None:
                corr["group_by"] = override.group_by
            if corr:
                changes["correlation"] = Correlation.model_validate({**self.correlation.model_dump(), **corr})
        elif override.group_by is not None:
            changes["subject_fields"] = override.group_by
        elif override.bands is not None or override.timespan_s is not None:
            raise ValueError(f"{self.id} has no correlation, so it has no bands or time window to change")
        return self.model_copy(update=changes)


class SkipReason(BaseModel):
    """Why a file or rule did not make it into the engine, and at which step."""

    where: Annotated[str, clip(300)]
    rule_id: Annotated[str | None, clip(200)] = None
    stage: Stage
    reason: Annotated[str, clip(500)] = Field(max_length=500)


class LoadResult(BaseModel):
    rules: list[RuleSpec] = Field(default_factory=list)
    skipped: list[SkipReason] = Field(default_factory=list)

    def extend(self, other: LoadResult) -> None:
        self.rules.extend(other.rules)
        self.skipped.extend(other.skipped)

    def skip(self, where: str, stage: Stage, reason: str, rule_id: str | None = None) -> None:
        self.skipped.append(SkipReason(where=where[:300], rule_id=rule_id, stage=stage, reason=reason[:500]))


class RuleSkipped(Exception):
    """One rule cannot be used; the reason is shown to the user and the run goes on."""

    def __init__(self, stage: Stage, reason: str) -> None:
        super().__init__(reason)
        self.stage: Stage = stage
        self.reason = reason[:500]
