"""A scripted backend and builders so the TUI can be driven without the real Runner."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, Fact
from gva.core.findings import (
    Confidence,
    Finding,
    Ledger,
    Origin,
    ProviderView,
    ReconciliationState,
    Severity,
    Stance,
    VerificationStatus,
)
from gva.core.results import Diff, RunResult
from gva.core.run import EventBus, RunEvent
from gva.interfaces.tui.backend import TuiBackend
from gva.interfaces.tui.models import (
    FieldInfo,
    LaunchRequest,
    ScopeVerdict,
    SnapshotAge,
    ToolInfo,
    WorkflowInfo,
)


class FakeBus(EventBus):
    """An in-memory bus that does not depend on the real EventBus being finished."""

    def __init__(self) -> None:
        self._subs: list[Callable[[RunEvent], Any]] = []

    def subscribe(self, cb):  # type: ignore[no-untyped-def]
        self._subs.append(cb)
        return lambda: self._subs.remove(cb)

    async def publish(self, event: RunEvent) -> None:
        for cb in list(self._subs):
            out = cb(event)
            if asyncio.iscoroutine(out):
                await out


def make_finding(
    title: str = "Weak cipher",
    state: ReconciliationState = ReconciliationState.AGREE,
    severity: Severity = Severity.HIGH,
    subject: str = "example.com:443",
    tool: str = "tls",
    rule_id: str | None = "TLS-001",
    summary: str = "TLS 1.0 is enabled.",
    views: list[ProviderView] | None = None,
    needs_review: bool = False,
    fact_refs: list[str] | None = None,
    evidence_refs: list[str] | None = None,
    key: str | None = None,
) -> Finding:
    has_rule = state not in (ReconciliationState.LLM_ONLY_SUPPORTED, ReconciliationState.LLM_ONLY_UNVERIFIED)
    refs = ["f1"] if fact_refs is None else fact_refs
    det = (
        DetFinding(
            rule_id=rule_id or "R",
            rule_source="gva",
            rule_version="1",
            title=title,
            description="Rule description",
            severity=severity,
            subject=subject,
            fact_refs=[],
            rule_confidence=0.9,
        )
        if has_rule
        else None
    )
    return Finding(
        fingerprint=Finding.make_fingerprint(tool, subject, key or title),
        tool=tool,
        subject=subject,
        title=title,
        severity=severity,
        state=state,
        origin=Origin.DETERMINISTIC if has_rule else Origin.LLM,
        rule_id=rule_id if has_rule else None,
        fact_refs=refs,
        evidence_refs=evidence_refs or [],
        det_finding=det,
        llm_views=views or [],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(
            rule=0.9 if has_rule else None, llm_verbalized=0.7, provider_agreement="2/3", self_consistency=None
        ),
        needs_review=needs_review,
        summary=summary,
        cwe=None,
        cves=[],
    )


def make_view(label: str = "model-A", justification: str = "Matches fact f1.", **kw: Any) -> ProviderView:
    base: dict[str, Any] = {
        "label": label,
        "blind_claimed": True,
        "stance": Stance.AGREE,
        "changed_from_blind": False,
        "justification": justification,
        "cited_fact_ids": ["f1"],
        "possible_sycophancy": False,
    }
    base.update(kw)
    return ProviderView(**base)


def all_state_findings() -> tuple[list[Finding], list[Finding]]:
    findings = [
        make_finding("Agreed issue", ReconciliationState.AGREE, Severity.CRITICAL, views=[make_view()]),
        make_finding("Rules only issue", ReconciliationState.DET_ONLY, Severity.MEDIUM),
        make_finding(
            "Disputed issue", ReconciliationState.DET_DISPUTED, Severity.LOW, views=[make_view(stance=Stance.DISPUTE)]
        ),
        make_finding("Models found this", ReconciliationState.LLM_ONLY_SUPPORTED, Severity.HIGH, views=[make_view()]),
        make_finding(
            "Needs a human", ReconciliationState.CONFLICT, Severity.HIGH, needs_review=True, views=[make_view()]
        ),
    ]
    hypothesis = make_finding(
        "Maybe an admin panel", ReconciliationState.LLM_ONLY_UNVERIFIED, Severity.INFO, views=[make_view()]
    )
    hypotheses = [hypothesis]
    return findings, hypotheses


DEFAULT_FACT = Fact(
    fact_id="f1", kind="proto", subject="example.com", value="TLSv1.0", source="tls", raw_span="Protocol: TLSv1.0"
)


def make_result(
    findings: list[Finding] | None = None,
    hypotheses: list[Finding] | None = None,
    name: str = "tls",
    run_id: str = "run-1",
    facts: list[Fact] | None = None,
) -> RunResult:
    now = datetime.now(UTC)
    report = DeterministicReport(
        tool=name,
        subject="example.com",
        facts=facts if facts is not None else [DEFAULT_FACT],
        findings=[],
    )
    return RunResult(
        run_id=run_id,
        kind="tool",
        name=name,
        started=now,
        finished=now,
        ledger=Ledger(run_id=run_id, findings=findings or [], hypotheses=hypotheses or [], errors={}),
        reports=[report],
        errors={},
    )


def in_domain(host: str, domain: str) -> bool:
    """True when ``host`` is ``domain`` or a name under it, never a look-alike such as ``notexample.com``."""
    host = host.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


class FakeBackend(TuiBackend):
    """Scripted backend: publishes real RunEvents, then returns a canned result."""

    def __init__(
        self,
        result: RunResult | None = None,
        tools: list[ToolInfo] | None = None,
        workflows: list[WorkflowInfo] | None = None,
        events: list[RunEvent] | None = None,
        fail_with: Exception | None = None,
        gate: asyncio.Event | None = None,
        diff: Diff | None = None,
        intel: list[SnapshotAge] | Exception | None = None,
        scope: Callable[[str, Path | None], ScopeVerdict] | None = None,
    ) -> None:
        self.result = result or make_result(*all_state_findings())
        self._tools = (
            tools
            if tools is not None
            else [
                ToolInfo(
                    name="tls",
                    summary="TLS checks",
                    tier="safe_active",
                    fields=[FieldInfo(name="host", required=True, primary=True)],
                ),
                ToolInfo(
                    name="nmap_deep",
                    summary="Root scan",
                    tier="intrusive",
                    fields=[FieldInfo(name="target", required=True, primary=True)],
                ),
                ToolInfo(
                    name="pcap",
                    summary="Packet capture",
                    status="Install the pcap extra: pip install 'gva-analyzer[pcap]'",
                ),
            ]
        )
        self._workflows = workflows or []
        self.scripted = events
        self.fail_with = fail_with
        self.gate = gate
        self._diff = diff
        self._intel = intel if intel is not None else [SnapshotAge(name="Oldest snapshot", age_days=1.5)]
        self._scope = scope
        self.requests: list[LaunchRequest] = []
        self.cancelled = False

    def tools(self) -> list[ToolInfo]:
        return self._tools

    def workflows(self) -> list[WorkflowInfo]:
        return self._workflows

    async def start(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        self.requests.append(request)
        script = self.scripted or [
            RunEvent(run_id=run_id, kind="run_started"),
            RunEvent(run_id=run_id, kind="stage", data={"stage": "D"}),
            RunEvent(run_id=run_id, kind="stage", data={"stage": "Q"}),
            RunEvent(run_id=run_id, kind="stage", provider="model-A", data={"stage": "B"}),
            RunEvent(run_id=run_id, kind="provider_done", provider="model-A"),
            RunEvent(run_id=run_id, kind="finding"),
        ]
        try:
            for event in script:
                if event.run_id == "x":
                    event = event.model_copy(update={"run_id": run_id})
                await events.publish(event)
                await asyncio.sleep(0)
            if self.gate is not None:
                await self.gate.wait()
            if self.fail_with is not None:
                raise self.fail_with
            await events.publish(RunEvent(run_id=run_id, kind="run_finished", data={"exit_code": 0}))
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        return self.result.model_copy(update={"run_id": run_id})

    def diff(self, result: RunResult) -> Diff:
        if self._diff is not None:
            return self._diff
        return Diff(new=list(result.ledger.findings), unchanged=[], resolved=[])

    def scope_check(self, target: str, scope_path: Path | None) -> ScopeVerdict:
        if self._scope is not None:
            return self._scope(target, scope_path)
        allowed = in_domain(target, "example.com")
        return ScopeVerdict(
            target=target, allowed=allowed, detail="allow.domains matched" if allowed else "not in allow list"
        )

    def intel_status(self) -> list[SnapshotAge]:
        if isinstance(self._intel, Exception):
            raise self._intel
        return self._intel
