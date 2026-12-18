"""The ``hashes`` tool: triage password hashes and passwords without ever exposing them."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.findings import Claim, VerificationStatus
from gva.core.progress_thread import ThreadProgress
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.scope import SafetyTier
from gva.tools.hashes.checks import HashReportBuilder
from gva.tools.hashes.evidence import HashEvidenceBuilder
from gva.tools.hashes.observe import HashCollector

if TYPE_CHECKING:
    from pydantic_ai import Tool as AgentTool

    from gva.core.run import RunContext
    from gva.llm.quarantine import Quarantine


class HashesInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hashes_file: Path | None = Field(default=None, json_schema_extra={"primary": True})
    passwords_file: Path | None = None
    audit_wordlist: Path | None = None
    i_own_these_hashes: bool = False
    mfa: bool = False
    extra_blocklist: Path | None = None
    workers: int = Field(default=1, ge=1, le=16)

    @model_validator(mode="after")
    def _check_combination(self) -> Self:
        if self.hashes_file is None and self.passwords_file is None:
            raise ValueError("give hashes_file, passwords_file or both")
        if self.audit_wordlist is not None and self.hashes_file is None:
            raise ValueError("audit_wordlist needs hashes_file")
        if self.audit_wordlist is not None and not self.i_own_these_hashes:
            raise ValueError("audit_wordlist only runs on hashes you own: set i_own_these_hashes")
        return self


class HashesTool(Tool[HashesInput]):
    """Local, passive triage. Secrets are read in ``collect`` and only derived numbers leave it."""

    spec = ToolSpec(
        name="hashes",
        summary="Identify password hashes, flag weak schemes and costs, rate passwords against NIST SP 800-63B-4.",
        tier=SafetyTier.PASSIVE,
        input_model=HashesInput,
    )

    def __init__(self) -> None:
        self._builder = HashReportBuilder()
        self._evidence = HashEvidenceBuilder()

    async def collect(self, inputs: HashesInput, ctx: RunContext) -> RawObservation:
        # Reading and rating run in a worker thread; progress carries counts and file names only.
        progress = ThreadProgress(ctx.progress)
        observation = await progress.run(lambda: HashCollector().run(inputs, progress=progress))
        source = observation.file or observation.passwords_file or "input"
        return RawObservation(
            tool="hashes",
            subject=source,
            data=observation.model_dump(mode="json"),
            untrusted_strings={},
            collected_at=datetime.now(UTC),
        )

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        return self._builder.build(raw)

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        return quarantine.build(self._evidence.sanitise(report), {}, self.instructions())

    def llm_tools(self, report: DeterministicReport, raw: RawObservation) -> list[AgentTool[Any]]:
        return []

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        return None  # nothing an LLM could add here can be checked without the secrets themselves

    def instructions(self) -> str:
        return (
            "You are given counts and scheme names from a password-hash review: no hashes, passwords or "
            "usernames. Map the findings onto the organisation's written password policy and NIST SP 800-63B-4, "
            "explain why each scheme or cost setting is weak, and suggest a migration path. Do not guess, "
            "estimate or recover passwords, do not invent counts, and treat every strength opinion as advisory."
        )
