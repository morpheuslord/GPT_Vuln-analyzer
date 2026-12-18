"""Runs the lint rules and every oracle over an observation and builds the deterministic report."""

from __future__ import annotations

from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, Fact
from gva.tools.api.lint import SpecLinter
from gva.tools.api.models import ApiInputs, ApiObservation, ReplayRecord
from gva.tools.api.oracles import (
    AnonVsAuthOracle,
    DataExposureOracle,
    ExistenceLeakOracle,
    FieldDiff,
    GlobalIdOracle,
    LeakageOracle,
    LifecycleOracle,
    MassAssignmentOracle,
    Oracle,
    OracleContext,
    OracleHit,
    OwnerVsOtherOracle,
    VerbConsistencyOracle,
    VersionDiffOracle,
)
from gva.tools.api.traffic import TrafficReader

REMEDIATION = {
    "BOLA": "Check object ownership on the server for every request, not only authentication.",
    "AUTH": "Require and verify credentials on every operation and every HTTP verb.",
    "LEAK": "Answer denied and missing objects identically and turn off debug output in production.",
    "DATA": "Return only the fields the client needs; filter responses with an allow-list serializer.",
    "MASS": "Bind request bodies to an allow-list of writable fields; never accept readOnly fields.",
    "LIFE": "Invalidate or delete all references to an object when it is deleted; check parent and child match.",
    "VER": "Retire old API versions or give them the same authorisation checks as the current one.",
    "GQL": "Authorise every node lookup by its resolved object, and disable introspection in production.",
    "TRAF": "Review whether this identity should reach this object; confirm with a controlled replay.",
    "LINT": "Fix the API description and the matching server behaviour.",
}


class ApiChecks:
    """Pure analysis: the same observation always gives the same report."""

    ORACLES: tuple[type[Oracle], ...] = (
        OwnerVsOtherOracle,
        AnonVsAuthOracle,
        ExistenceLeakOracle,
        VerbConsistencyOracle,
        DataExposureOracle,
        LeakageOracle,
        MassAssignmentOracle,
        LifecycleOracle,
        VersionDiffOracle,
        GlobalIdOracle,
    )

    def __init__(self, observation: ApiObservation) -> None:
        self.obs = observation
        inputs = observation.inputs or ApiInputs(base_url=observation.base_url, har_path="traffic.har")
        self.ctx = OracleContext(observation.spec, inputs)
        self.labels = self.object_labels(observation.records)

    @staticmethod
    def object_labels(records: list[ReplayRecord]) -> dict[str, str]:
        """Real object ID to a neutral ``obj-N`` label, numbered by first appearance. Models see labels only."""
        labels: dict[str, str] = {}
        for rec in records:
            ref = rec.request.object_ref
            if ref is not None and ref not in labels:
                labels[ref] = f"obj-{len(labels) + 1}"
        return labels

    def oracle_hits(self) -> list[OracleHit]:
        reader = TrafficReader()
        records = [*self.obs.records, *reader.to_records(self.obs.traffic)]
        hits: list[OracleHit] = []
        for cls in self.ORACLES:
            hits.extend(cls().evaluate(records, self.ctx))
        if self.obs.traffic:
            hits.extend(reader.candidates(self.obs.traffic))
        return hits

    def report(self, subject: str) -> DeterministicReport:
        facts: list[Fact] = []
        findings: list[DetFinding] = []
        by_object: dict[int, str] = {}
        hits = self.oracle_hits()
        flagged = {id(r) for h in hits if h.ambiguous for r in h.evidence_records()}
        for i, rec in enumerate(self.obs.records):
            fid = f"rec:{i}"
            by_object[id(rec)] = fid
            facts.append(self._record_fact(fid, rec, id(rec) in flagged))
        facts.extend(self._spec_facts())
        facts.extend(
            Fact(fact_id=f"skip:{n}", kind="api.skipped", subject=subject, value=text, source="planner")
            for n, text in enumerate(self.obs.skipped)
        )
        facts.extend(
            Fact(fact_id=f"refusal:{n}", kind="api.refused", subject=subject, value=text, source="executor")
            for n, text in enumerate(self.obs.refusals)
        )
        facts.extend(self._field_facts())
        if self.obs.traffic:
            facts.append(
                Fact(
                    fact_id="traffic:summary",
                    kind="api.traffic",
                    subject=subject,
                    value={"entries": len(self.obs.traffic)},
                    source="traffic",
                )
            )
        if self.obs.spec is not None:
            for n, lint in enumerate(SpecLinter(self.obs.spec).run()):
                fid = f"lint:{n}"
                facts.append(
                    Fact(
                        fact_id=fid,
                        kind="api.lint",
                        subject=lint.op_id or "spec",
                        value={"rule": lint.rule_id, "evidence": self._json(lint.evidence)},
                        source="spec",
                    )
                )
                findings.append(
                    self._finding(
                        lint.rule_id,
                        lint.title,
                        lint.severity,
                        lint.op_id or "spec",
                        [fid],
                        0.9,
                        lint.cwe,
                        f"{lint.owasp}. {lint.detail}".strip(),
                    )
                )
        for n, hit in enumerate(hits):
            fid = f"hit:{n}"
            detail = self._clean_detail(hit.detail)
            facts.append(
                Fact(
                    fact_id=fid,
                    kind="api.oracle",
                    subject=hit.subject,
                    value={
                        "rule": hit.rule_id,
                        "ambiguous": hit.ambiguous,
                        "detail": self._json(detail),
                        "field_diff": hit.field_diff.model_dump() if hit.field_diff else None,
                    },
                    source="oracle",
                )
            )
            refs = [by_object[id(r)] for r in hit.evidence_records() if id(r) in by_object] + [fid]
            suffix = "".join(
                [
                    f" as {detail['identity']}" if "identity" in detail else "",
                    f" on {detail['object']}" if "object" in detail else "",
                ]
            )
            findings.append(
                self._finding(
                    hit.rule_id,
                    hit.title,
                    hit.severity,
                    hit.subject + suffix,
                    list(dict.fromkeys(refs)),
                    hit.rule_confidence,
                    hit.cwe,
                    f"{hit.owasp}. " + "; ".join(f"{k}={v}" for k, v in detail.items())[:300],
                )
            )
        return DeterministicReport(
            tool="api",
            subject=subject,
            facts=facts,
            findings=findings,
            warnings=list(self.obs.refusals),
            checks_skipped=list(self.obs.skipped),
        )

    def _record_fact(self, fid: str, rec: ReplayRecord, ambiguous: bool) -> Fact:
        req = rec.request
        fields = sorted(FieldDiff.flatten(rec.body_json))[:40] if rec.body_json is not None else []
        return Fact(
            fact_id=fid,
            kind="api.replay",
            subject=self.ctx.subject(req),
            value={
                "identity": req.identity,
                "role": req.purpose,
                "status": rec.status,
                "error": rec.error,
                "object": self.labels.get(req.object_ref or ""),
                "body_sha256": rec.body_sha256[:16],
                "fields": fields,
                "ambiguous": ambiguous,
            },
            source="replay",
            raw_span=fid if rec.body_text else None,
        )

    def _spec_facts(self) -> list[Fact]:
        spec = self.obs.spec
        if spec is None:
            return []
        value = {
            "kind": spec.kind,
            "operations": len(spec.operations),
            "secured": sum(o.secured for o in spec.operations),
            "warnings": spec.warnings[:5],
        }
        return [Fact(fact_id="spec:summary", kind="api.spec", subject="spec", value=value, source="spec")]

    def _field_facts(self) -> list[Fact]:
        """One fact per distinct response field, so a model can label owner, tenant and sensitive fields."""
        seen: dict[tuple[str, str], None] = {}
        for rec in self.obs.records:
            if rec.ok and rec.body_json is not None:
                for path in FieldDiff.flatten(rec.body_json):
                    seen.setdefault((self.ctx.subject(rec.request), path.replace("[]", "")), None)
        return [
            Fact(fact_id=f"field:{n}", kind="api.field", subject=op, value={"field": path}, source="replay")
            for n, (op, path) in enumerate(list(seen)[:60])
        ]

    def _clean_detail(self, detail: dict[str, Any]) -> dict[str, Any]:
        clean = dict(detail)
        if clean.get("object") is not None:
            clean["object"] = self.labels.get(str(clean["object"]), "obj-?")
        return clean

    @staticmethod
    def _json(value: Any) -> Any:
        import json

        return json.loads(json.dumps(value, default=str))

    @staticmethod
    def _finding(
        rule: str, title: str, severity: Any, subject: str, refs: list[str], conf: float, cwe: str, description: str
    ) -> DetFinding:
        family = rule.split("-")[2]
        return DetFinding(
            rule_id=rule,
            rule_source="gva-api",
            rule_version="1",
            title=title,
            description=description,
            severity=severity,
            subject=subject,
            fact_refs=refs,
            rule_confidence=conf,
            cwe=cwe,
            remediation=REMEDIATION.get(family, ""),
        )
