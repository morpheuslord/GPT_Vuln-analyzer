"""Plain data the TUI passes between its views and its backend."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class FieldInfo(BaseModel):
    """One input a tool or workflow takes."""

    name: str
    required: bool = False
    primary: bool = False
    description: str = ""


class ToolInfo(BaseModel):
    """A tool as the launcher lists it. ``status`` is ``"ok"`` or the reason it cannot run."""

    name: str
    summary: str = ""
    tier: str = "passive"
    status: str = "ok"
    fields: list[FieldInfo] = Field(default_factory=list)

    @property
    def available(self) -> bool:
        return self.status == "ok"


class WorkflowInfo(BaseModel):
    """A workflow file the launcher can run."""

    name: str
    path: Path
    description: str = ""


class LaunchRequest(BaseModel):
    """What the user asked to run."""

    kind: Literal["tool", "workflow"]
    name: str
    inputs: dict[str, str] = Field(default_factory=dict)
    scope_path: Path | None = None
    allow_intrusive: bool = False
    llm_mode: str | None = None
    providers: list[str] = Field(default_factory=list)
    workflow_path: Path | None = None


class ScopeVerdict(BaseModel):
    """The answer to "is this target in scope?"."""

    target: str
    allowed: bool
    detail: str = ""


class SnapshotAge(BaseModel):
    """How old an intel snapshot is. ``age_days`` is ``None`` when nothing was downloaded."""

    name: str
    age_days: float | None
    stale: bool = False
