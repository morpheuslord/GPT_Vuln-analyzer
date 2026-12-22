"""Fake tools, registry, guard, runner, findings DB and pipeline for workflow tests. Nothing here touches a network."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

from pydantic import BaseModel, Field, SecretStr

from gva.core.evidence import DeterministicReport, DetFinding, Fact
from gva.core.findings import (
    Confidence,
    Finding,
    Ledger,
    Origin,
    ReconciliationState,
    Severity,
    VerificationStatus,
)
from gva.core.results import Diff, RunResult
from gva.core.run import RunEvent
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.errors import ConfigError, ScopeViolation, ToolUnavailable
from gva.scope import SafetyTier


def make_finding(
    tool: str, subject: str, key: str, severity: Severity, state: ReconciliationState = ReconciliationState.DET_ONLY
) -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint(tool, subject, key),
        tool=tool,
        subject=subject,
        title=f"{key} on {subject}",
        severity=severity,
        state=state,
        origin=Origin.DETERMINISTIC,
        rule_id=key,
        fact_refs=[],
        evidence_refs=[],
        det_finding=None,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=1.0, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary="",
        cwe=None,
        cves=[],
    )


class Tracker:
    """Counts how many invocations overlap, so tests can check concurrency limits."""

    def __init__(self) -> None:
        self.active = 0
        self.peak = 0
        self.calls: list[Any] = []

    async def hold(self, delay: float = 0.01) -> None:
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(delay)
        finally:
            self.active -= 1


class HostIn(BaseModel):
    host: str = Field(json_schema_extra={"primary": True})


class DomainIn(BaseModel):
    domain: str = Field(json_schema_extra={"primary": True})


class UriIn(BaseModel):
    uri: str = Field(json_schema_extra={"primary": True})
    cursor: str | None = None
    mfa_token: SecretStr | None = None


class PlainUriIn(BaseModel):
    """Like ``UriIn`` but with the token as plain text, as a careless tool might declare it."""

    uri: str = Field(json_schema_extra={"primary": True})
    mfa_token: str | None = None


class TargetsIn(BaseModel):
    targets: list[str] = Field(json_schema_extra={"primary": True})


class NoPrimaryIn(BaseModel):
    host: str


class NothingIn(BaseModel):
    pass


class FakeTool(Tool[Any]):
    """Base for the fakes: no installs, one fact per observation, a finding when the subject has 'vuln'."""

    tracker: ClassVar[Tracker] = Tracker()
    subject_field: ClassVar[str] = "host"

    def check_available(self) -> None:
        return None

    def subject_of(self, inputs: BaseModel) -> str:
        return str(getattr(inputs, self.subject_field, "none"))

    async def collect(self, inputs: Any, ctx: Any) -> RawObservation:
        self.tracker.calls.append(inputs)
        await self.tracker.hold()
        return RawObservation(
            tool=self.spec.name,
            subject=self.subject_of(inputs),
            data=self.data_for(inputs, ctx),
            collected_at=datetime.now(UTC),
        )

    def data_for(self, inputs: Any, ctx: Any) -> Any:
        return {"host": self.subject_of(inputs)}

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        facts = [Fact(fact_id="f1", kind="fake", subject=raw.subject, value=1, source="fake")]
        findings = []
        if "vuln" in raw.subject:
            findings.append(
                DetFinding(
                    rule_id="FAKE-1",
                    rule_source="tests",
                    rule_version="1",
                    title="vulnerable",
                    severity=Severity.HIGH,
                    subject=raw.subject,
                    fact_refs=["f1"],
                    rule_confidence=1.0,
                )
            )
        return DeterministicReport(tool=raw.tool, subject=raw.subject, facts=facts, findings=findings)


class ProbeTool(FakeTool):
    spec: ClassVar[ToolSpec] = ToolSpec(name="probe", summary="p", tier=SafetyTier.SAFE_ACTIVE, input_model=HostIn)
    tracker: ClassVar[Tracker] = Tracker()

    def data_for(self, inputs: Any, ctx: Any) -> Any:
        host = inputs.host
        return {"host": host, "resolved": True, "port_443_open": host.startswith("a")}


class ListerTool(FakeTool):
    spec: ClassVar[ToolSpec] = ToolSpec(name="lister", summary="l", tier=SafetyTier.PASSIVE, input_model=DomainIn)
    subject_field = "domain"
    tracker: ClassVar[Tracker] = Tracker()
    hosts: ClassVar[Any] = ["a.example.com", "b.example.com"]

    def data_for(self, inputs: Any, ctx: Any) -> Any:
        return {"hosts": self.hosts}


class SlowTool(FakeTool):
    spec: ClassVar[ToolSpec] = ToolSpec(name="slow", summary="s", tier=SafetyTier.PASSIVE, input_model=DomainIn)
    subject_field = "domain"
    tracker: ClassVar[Tracker] = Tracker()

    async def collect(self, inputs: Any, ctx: Any) -> RawObservation:
        self.tracker.calls.append(inputs)
        await asyncio.sleep(30)
        raise AssertionError("should have timed out")


class FlakyTool(FakeTool):
    """Fails the first ``fail_times`` attempts for each domain, then succeeds."""

    spec: ClassVar[ToolSpec] = ToolSpec(name="flaky", summary="f", tier=SafetyTier.PASSIVE, input_model=DomainIn)
    subject_field = "domain"
    tracker: ClassVar[Tracker] = Tracker()
    fail_times: ClassVar[int] = 2
    seen: ClassVar[dict[str, int]] = {}

    async def collect(self, inputs: Any, ctx: Any) -> RawObservation:
        count = self.seen.get(inputs.domain, 0) + 1
        self.seen[inputs.domain] = count
        if count <= self.fail_times:
            raise RuntimeError(f"boom {count}")
        return await super().collect(inputs, ctx)


class IngestTool(FakeTool):
    """Reports the cursor it was given and always offers a new one."""

    spec: ClassVar[ToolSpec] = ToolSpec(name="ingest", summary="i", tier=SafetyTier.PASSIVE, input_model=UriIn)
    subject_field = "uri"
    tracker: ClassVar[Tracker] = Tracker()
    next_cursor: ClassVar[Any] = "cursor-2"

    def data_for(self, inputs: Any, ctx: Any) -> Any:
        return {"seen_cursor": inputs.cursor, "uri": inputs.uri, "has_mfa": inputs.mfa_token is not None}

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        base = super().analyse(raw)
        fact = Fact(fact_id="c1", kind="ingest.next_cursor", subject=raw.subject, value=self.next_cursor, source="fake")
        return base.model_copy(update={"facts": [*base.facts, fact]})


class ScoreTool(FakeTool):
    spec: ClassVar[ToolSpec] = ToolSpec(
        name="score", summary="c", tier=SafetyTier.PASSIVE, input_model=NothingIn, consumes_findings=True
    )
    subject_field = "none"
    tracker: ClassVar[Tracker] = Tracker()

    def data_for(self, inputs: Any, ctx: Any) -> Any:
        return {"upstream": len(ctx.findings_input.findings) if ctx.findings_input else None}


class IntrusiveFake(FakeTool):
    spec: ClassVar[ToolSpec] = ToolSpec(name="poke", summary="x", tier=SafetyTier.INTRUSIVE, input_model=HostIn)
    tracker: ClassVar[Tracker] = Tracker()


class LeakyTool(FakeTool):
    """Fails with the MFA token in its message, to prove the engine redacts it."""

    spec: ClassVar[ToolSpec] = ToolSpec(name="leaky", summary="x", tier=SafetyTier.PASSIVE, input_model=PlainUriIn)
    subject_field = "uri"
    tracker: ClassVar[Tracker] = Tracker()

    async def collect(self, inputs: Any, ctx: Any) -> RawObservation:
        raise RuntimeError(f"auth failed for token {inputs.mfa_token}")


class MultiTool(FakeTool):
    """An active tool whose primary field is a list of targets."""

    spec: ClassVar[ToolSpec] = ToolSpec(name="multi", summary="m", tier=SafetyTier.SAFE_ACTIVE, input_model=TargetsIn)
    tracker: ClassVar[Tracker] = Tracker()

    def subject_of(self, inputs: BaseModel) -> str:
        return ",".join(getattr(inputs, "targets", []))


class BlindTool(FakeTool):
    """An active tool that marks no primary field, so the engine cannot check its target."""

    spec: ClassVar[ToolSpec] = ToolSpec(name="blind", summary="b", tier=SafetyTier.SAFE_ACTIVE, input_model=NoPrimaryIn)
    tracker: ClassVar[Tracker] = Tracker()


ALL_TOOLS = (
    LeakyTool,
    ProbeTool,
    ListerTool,
    SlowTool,
    FlakyTool,
    IngestTool,
    ScoreTool,
    IntrusiveFake,
    MultiTool,
    BlindTool,
)


def reset_fakes() -> None:
    for cls in ALL_TOOLS:
        cls.tracker = Tracker()
    FlakyTool.seen = {}
    FlakyTool.fail_times = 2
    ListerTool.hosts = ["a.example.com", "b.example.com"]
    IngestTool.next_cursor = "cursor-2"


class FakeRegistry:
    """A fresh registry holding only the fakes asked for."""

    def __init__(self, *classes: type[Tool[Any]]) -> None:
        self._tools = {cls.spec.name: cls for cls in (classes or ALL_TOOLS)}

    def get(self, name: str) -> Tool[Any]:
        if name not in self._tools:
            raise ToolUnavailable(f"no such tool: {name}")
        return self._tools[name]()


def in_domain(host: str, domain: str) -> bool:
    """True when ``host`` is ``domain`` or a name under it, never a look-alike such as ``notexample.com``."""
    host = host.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


class FakeGuard:
    """Allows hosts under example.com (or an explicit set), refuses intrusive unless allowed."""

    def __init__(self, scope: Any, allow_intrusive: bool = False, allowed: set[str] | None = None) -> None:
        self.scope = scope
        self.allow_intrusive = allow_intrusive
        self.allowed = allowed
        self.targets: list[str] = []
        self.tiers: list[SafetyTier] = []

    def check_target(self, target: str) -> None:
        self.targets.append(target)
        ok = target in self.allowed if self.allowed is not None else in_domain(target, "example.com")
        if not ok:
            raise ScopeViolation(f"{target} is out of scope")

    def check_tier(self, tier: SafetyTier) -> None:
        self.tiers.append(tier)
        if tier is SafetyTier.INTRUSIVE and not self.allow_intrusive:
            raise ScopeViolation("intrusive tier needs --allow-intrusive")

    def check_port(self, port: int) -> None:
        if port != 443:
            raise ScopeViolation(f"port {port} is outside the allowed ports")

    def check_resolved(self, name: str, ips: Any) -> None:
        return None


class FakeFindingsDB:
    """In-memory stand-in for ``FindingsDB`` with the same public methods."""

    shared: ClassVar[dict[Path, FakeFindingsDB]] = {}

    def __init__(self, path: Path) -> None:
        self.runs: list[tuple[str, str]] = []
        self.findings: dict[str, list[Finding]] = {}

    @classmethod
    def factory(cls, store: dict[Path, FakeFindingsDB]) -> Any:
        def make(path: Path) -> FakeFindingsDB:
            return store.setdefault(path, cls(path))

        return make

    def record(self, result: RunResult) -> None:
        self.runs.append((result.run_id, result.name))
        self.findings[result.run_id] = list(result.ledger.findings)

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        ids = [rid for rid, n in self.runs if n == name]
        return ids[-1] if ids else None

    def load(self, run_id: str) -> list[Finding]:
        return self.findings.get(run_id, [])

    def diff(self, result: RunResult, previous_run_id: str | None) -> Diff:
        old = {f.fingerprint: f for f in self.load(previous_run_id)} if previous_run_id else {}
        now = {f.fingerprint: f for f in result.ledger.findings}
        return Diff(
            new=[f for k, f in now.items() if k not in old],
            unchanged=[f for k, f in now.items() if k in old],
            resolved=[f for k, f in old.items() if k not in now],
        )


class FakeWriter:
    """Writes a tiny file so tests can see where reports land."""

    def __init__(self, fmt: str) -> None:
        self.fmt = fmt

    def write(self, result: RunResult, diff: Diff | None, out_dir: Path) -> Path:
        path = out_dir / f"gva-{result.run_id}.{self.fmt}"
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{len(result.ledger.findings)} findings, diff={'yes' if diff else 'no'}")
        except OSError as exc:
            raise ConfigError(f"cannot write report to {out_dir}: {exc}") from exc
        return path


class FakePipeline:
    """Turns every deterministic finding into a ``DET_ONLY`` finding and counts calls and chunk sizes."""

    def __init__(self) -> None:
        self.chunks: list[int] = []
        self.modes: list[Any] = []
        self.fail_on_call: set[int] = set()
        self.state = ReconciliationState.DET_ONLY

    async def run(self, tool: Any, observations: list[Any], ctx: Any) -> Ledger:
        call = len(self.chunks)
        self.chunks.append(len(observations))
        self.modes.append(ctx.llm_mode)
        if call in self.fail_on_call:
            raise RuntimeError("provider exploded")
        findings = [
            make_finding(tool.spec.name, df.subject, df.rule_id, df.severity, self.state)
            for _, report in observations
            for df in report.findings
        ]
        return Ledger(run_id=ctx.run_id, findings=findings, hypotheses=[], errors={})


class FakeBus:
    """Collects events instead of fanning them out."""

    def __init__(self) -> None:
        self.events: list[RunEvent] = []

    async def publish(self, event: RunEvent) -> None:
        self.events.append(event)

    def kinds(self) -> list[str]:
        return [e.kind for e in self.events]


def fake_runner(registry: FakeRegistry, pipeline: FakePipeline) -> Any:
    return SimpleNamespace(registry=registry, pipeline=pipeline)
