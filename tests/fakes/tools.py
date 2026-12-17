"""Small fake tools used to test the registry, the runner and the pipeline."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from gva.core.evidence import DeterministicReport, DetFinding, Fact, Severity
from gva.core.run import RunContext
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.scope import SafetyTier


class EchoInput(BaseModel):
    """Input for the echo tools: just a target."""

    target: str = Field(json_schema_extra={"primary": True})


class EchoTool(Tool[EchoInput]):
    """Safe-active tool that echoes its target back as two facts and one finding."""

    spec = ToolSpec(
        name="echo",
        summary="Echoes the target back as facts.",
        tier=SafetyTier.SAFE_ACTIVE,
        input_model=EchoInput,
    )

    async def collect(self, inputs: EchoInput, ctx: RunContext) -> RawObservation:
        return RawObservation(
            tool=self.spec.name,
            subject=inputs.target,
            data={"target": inputs.target},
            untrusted_strings={"banner-1": inputs.target},
            collected_at=datetime(2026, 1, 1, tzinfo=UTC),
        )

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        facts = [
            Fact(fact_id="f1", kind="echo.target", subject=raw.subject, value=raw.subject, source="echo"),
            Fact(
                fact_id="f2",
                kind="echo.length",
                subject=raw.subject,
                value=len(raw.subject),
                source="echo",
                raw_span="banner-1",
            ),
        ]
        finding = DetFinding(
            rule_id="ECHO-001",
            rule_source="fake",
            rule_version="1",
            title=f"Echoed {raw.subject}",
            severity=Severity.INFO,
            subject=raw.subject,
            fact_refs=["f1"],
            rule_confidence=0.9,
        )
        return DeterministicReport(tool=self.spec.name, subject=raw.subject, facts=facts, findings=[finding])


class IntrusiveTool(EchoTool):
    """Same behaviour as the echo tool but declared intrusive."""

    spec = ToolSpec(
        name="intrusive",
        summary="Pretends to be an intrusive check.",
        tier=SafetyTier.INTRUSIVE,
        input_model=EchoInput,
    )


class NeedsExtraTool(EchoTool):
    """Needs a module that is never installed, provided by the ``pcap`` extra."""

    spec = ToolSpec(
        name="needs_extra",
        summary="Needs an optional module.",
        tier=SafetyTier.PASSIVE,
        input_model=EchoInput,
        extra="pcap",
        required_modules=("definitely_missing_mod",),
    )
