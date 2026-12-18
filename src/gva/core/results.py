"""Models for the outcome of a run and for comparing two runs."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from gva.core.evidence import DeterministicReport
from gva.core.findings import Finding, Ledger


class RunResult(BaseModel):
    run_id: str
    kind: Literal["tool", "workflow"]
    name: str
    started: datetime
    finished: datetime
    ledger: Ledger
    reports: list[DeterministicReport]
    errors: dict[str, str]


class Diff(BaseModel):
    new: list[Finding]
    unchanged: list[Finding]
    resolved: list[Finding]
