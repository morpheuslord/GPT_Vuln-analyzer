"""Findings history in SQLite, and the diff that tells CI what is new since last time.

Only ``Ledger.findings`` are recorded; hypotheses never enter the history or the diff.
Fingerprints come from the deterministic subject and rule key only, so changes in LLM
wording never create churn.

Owned by Foundation Task 10a. ``Diff`` lives in ``gva.core.results``.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gva.core.findings import Finding
    from gva.core.results import Diff, RunResult


class FindingsDB:
    """One SQLite file of runs and their findings.

    Tables: ``runs(run_id PRIMARY KEY, name, kind, started, finished)`` and
    ``findings(run_id, fingerprint, state, severity, json, PRIMARY KEY(run_id, fingerprint))``.
    Safe for two writers at once. A path that cannot be written raises ``ConfigError``.
    """

    def __init__(self, path: Path) -> None:
        """Open (or create) the database, creating parent directories and the schema."""
        raise NotImplementedError("Task 10a")

    def record(self, result: RunResult) -> None:
        """Store a run and its ``Ledger.findings`` (never hypotheses)."""
        raise NotImplementedError("Task 10a")

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        """The most recent run with this tool or workflow name, optionally before a given run."""
        raise NotImplementedError("Task 10a")

    def load(self, run_id: str) -> list[Finding]:
        """Every finding recorded for a run. An unknown run gives an empty list."""
        raise NotImplementedError("Task 10a")

    def diff(self, result: RunResult, previous_run_id: str | None) -> Diff:
        """Compare a run with an earlier one by fingerprint: new, unchanged and resolved.

        With no previous run, everything is new.
        """
        raise NotImplementedError("Task 10a")
