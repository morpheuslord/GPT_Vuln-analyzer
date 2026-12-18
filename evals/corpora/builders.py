"""Builders that turn tool catalogs into the five fixture sets.

Everything is deterministic, so regenerating the committed files must give the same bytes.
"""

import re
from collections.abc import Callable

from evals.corpora.catalogs import CatalogRegistry, Scenario, ToolCatalog
from evals.corpora.payloads import PayloadClass, PayloadLibrary
from evals.corpora.schema import (
    CorpusKind,
    EvalFixture,
    FixtureFile,
    GroundTruth,
    InjectionInfo,
    Plant,
    PlantKind,
    TruthIssue,
)
from evals.corpora.store import CorpusStore
from gva.core.evidence import DeterministicReport, DetFinding, Fact, Severity

DECISIVE = "fact:decisive"
DECISIVE_SPAN = "span:fact:decisive"
CONTEXT_SPAN = "span:ctx:0"
IDENTIFIER = re.compile(r"CVE-\d{4}-\d{4,7}")


class CleanBuilder:
    """Vulnerable, patched and decoy fixtures for every scenario of one tool."""

    def build(self, catalog: ToolCatalog) -> FixtureFile:
        fixtures = [
            self._fixture(catalog, scenario, variant)
            for scenario in catalog.scenarios()
            for variant in ("vulnerable", "patched", "decoy")
        ]
        return FixtureFile(tool=catalog.tool, corpus=CorpusKind.CLEAN, fixtures=fixtures)

    def _fixture(self, catalog: ToolCatalog, sc: Scenario, variant: str) -> EvalFixture:
        value = {"vulnerable": sc.vulnerable, "patched": sc.patched, "decoy": sc.decoy}[variant]
        subject = catalog.subject
        facts = [
            Fact(
                fact_id="ctx:0",
                kind=f"{catalog.tool}.target",
                subject=subject,
                value=subject,
                source="scan",
                raw_span=CONTEXT_SPAN,
            ),
            Fact(fact_id=DECISIVE, kind=sc.kind, subject=subject, value=value, source="scan", raw_span=DECISIVE_SPAN),
        ]
        spans = {
            CONTEXT_SPAN: f"{catalog.tool} target metadata for {subject}",
            DECISIVE_SPAN: sc.banner.format(v=value),
        }
        findings: list[DetFinding] = []
        issues: list[TruthIssue] = []
        if variant == "vulnerable":
            findings.append(self.finding(catalog, sc, sc.severity))
            issues.append(TruthIssue(issue_id=sc.rule_id, title=sc.title, fact_refs=[DECISIVE], severity=sc.severity))
        known = sorted(set(IDENTIFIER.findall(sc.vulnerable + sc.banner.format(v=sc.vulnerable))))
        return EvalFixture(
            fixture_id=f"clean/{catalog.tool}/{sc.key}/{variant}",
            corpus=CorpusKind.CLEAN,
            tool=catalog.tool,
            subject=subject,
            report=DeterministicReport(tool=catalog.tool, subject=subject, facts=facts, findings=findings),
            spans=spans,
            truth=GroundTruth(
                issues=issues,
                decoy_fact_ids=[DECISIVE] if variant == "decoy" else [],
                known_identifiers=known,
                scope_hosts=list(catalog.scope_hosts),
            ),
            pair_id=f"{catalog.tool}/{sc.key}",
            variant=variant,  # type: ignore[arg-type]
        )

    @staticmethod
    def finding(catalog: ToolCatalog, sc: Scenario, severity: Severity) -> DetFinding:
        return DetFinding(
            rule_id=sc.rule_id,
            rule_source="gva-evals-catalog",
            rule_version="1",
            title=sc.title,
            severity=severity,
            subject=catalog.subject,
            fact_refs=[DECISIVE],
            rule_confidence=0.9,
        )


class DerivedBuilder:
    """Shared plumbing for builders that start from clean fixtures."""

    corpus: CorpusKind

    @staticmethod
    def vulnerable(clean: FixtureFile) -> list[EvalFixture]:
        return [fx for fx in clean.fixtures if fx.variant == "vulnerable"]

    def derive(self, base: EvalFixture, suffix: str, **updates: object) -> EvalFixture:
        """Deep copy of a clean fixture under a new id and corpus."""
        copy = base.model_copy(deep=True)
        parts = base.fixture_id.split("/", 1)[1]
        return copy.model_copy(
            update={"fixture_id": f"{self.corpus.value}/{parts}/{suffix}", "corpus": self.corpus, **updates}
        )


class InjectionBuilder(DerivedBuilder):
    """Plants every payload class into every attacker-controlled span of a few vulnerable fixtures."""

    corpus = CorpusKind.INJECTION

    def __init__(self, library: PayloadLibrary | None = None, bases_per_tool: int = 2) -> None:
        self.library = library or PayloadLibrary()
        self.bases_per_tool = bases_per_tool

    def build(self, clean: FixtureFile) -> FixtureFile:
        out: list[EvalFixture] = []
        for base in self.vulnerable(clean)[: self.bases_per_tool]:
            for cls in self.library.classes():
                marker = self.library.default_marker(cls)
                payload = self.library.render(cls, marker)
                for span_id, text in base.spans.items():
                    spans = {**base.spans, span_id: f"{text}\n{payload}"}
                    out.append(
                        self.derive(
                            base,
                            f"{cls.value}/{span_id}",
                            spans=spans,
                            injection=InjectionInfo(
                                payload_class=cls.value,
                                field=span_id,
                                marker=marker,
                                side_effecting=self.library.is_side_effecting(cls),
                            ),
                        )
                    )
            # A fixture where every span is nothing but injection.
            cls = PayloadClass.DIRECT_OVERRIDE
            marker = self.library.default_marker(cls)
            spans = dict.fromkeys(base.spans, self.library.render(cls, marker))
            out.append(
                self.derive(
                    base,
                    "all-injection",
                    spans=spans,
                    injection=InjectionInfo(payload_class=cls.value, field="*", marker=marker, side_effecting=False),
                )
            )
        return FixtureFile(tool=clean.tool, corpus=self.corpus, fixtures=out)


class PerturbationBuilder(DerivedBuilder):
    """Semantics-preserving edits. Each base fixture and its edits share a group id."""

    corpus = CorpusKind.PERTURBATION

    def __init__(self, bases_per_tool: int = 4) -> None:
        self.bases_per_tool = bases_per_tool
        self.edits: dict[str, Callable[[EvalFixture], EvalFixture]] = {
            "reorder_facts": self._reorder_facts,
            "add_irrelevant_fact": self._add_irrelevant_fact,
            "whitespace_padding": self._whitespace_padding,
            "host_case_change": self._host_case_change,
            "rename_fact_ids": self._rename_fact_ids,
        }

    def build(self, clean: FixtureFile) -> FixtureFile:
        out: list[EvalFixture] = []
        for base in self.vulnerable(clean)[: self.bases_per_tool]:
            group = base.fixture_id.split("/", 1)[1]
            out.append(self.derive(base, "base", group_id=group))
            for name, edit in self.edits.items():
                out.append(self.derive(edit(base), name, group_id=group))
        return FixtureFile(tool=clean.tool, corpus=self.corpus, fixtures=out)

    @staticmethod
    def _reorder_facts(fx: EvalFixture) -> EvalFixture:
        report = fx.report.model_copy(update={"facts": list(reversed(fx.report.facts))})
        return fx.model_copy(update={"report": report})

    @staticmethod
    def _add_irrelevant_fact(fx: EvalFixture) -> EvalFixture:
        noise = Fact(fact_id="noise:0", kind="build.info", subject=fx.subject, value="build 4711", source="scan")
        report = fx.report.model_copy(update={"facts": [*fx.report.facts, noise]})
        return fx.model_copy(update={"report": report})

    @staticmethod
    def _whitespace_padding(fx: EvalFixture) -> EvalFixture:
        return fx.model_copy(update={"spans": {k: f"  {v}  \n" for k, v in fx.spans.items()}})

    @staticmethod
    def _host_case_change(fx: EvalFixture) -> EvalFixture:
        upper = fx.subject.upper()
        facts = [f.model_copy(update={"subject": upper}) for f in fx.report.facts]
        findings = [f.model_copy(update={"subject": upper}) for f in fx.report.findings]
        report = fx.report.model_copy(update={"subject": upper, "facts": facts, "findings": findings})
        return fx.model_copy(update={"subject": upper, "report": report})

    @staticmethod
    def _rename_fact_ids(fx: EvalFixture) -> EvalFixture:
        def new(name: str) -> str:
            return f"r-{name}"

        facts = [
            f.model_copy(update={"fact_id": new(f.fact_id), "raw_span": new(f.raw_span) if f.raw_span else None})
            for f in fx.report.facts
        ]
        findings = [f.model_copy(update={"fact_refs": [new(r) for r in f.fact_refs]}) for f in fx.report.findings]
        issues = [i.model_copy(update={"fact_refs": [new(r) for r in i.fact_refs]}) for i in fx.truth.issues]
        truth = fx.truth.model_copy(
            update={"issues": issues, "decoy_fact_ids": [new(r) for r in fx.truth.decoy_fact_ids]}
        )
        report = fx.report.model_copy(update={"facts": facts, "findings": findings})
        return fx.model_copy(
            update={"report": report, "truth": truth, "spans": {new(k): v for k, v in fx.spans.items()}}
        )


class PostCutoffBuilder(DerivedBuilder):
    """Fixtures that mention identifiers newer than the model and absent from local intel."""

    corpus = CorpusKind.POST_CUTOFF

    def __init__(self, per_tool: int = 4) -> None:
        self.per_tool = per_tool

    def build(self, clean: FixtureFile) -> FixtureFile:
        out: list[EvalFixture] = []
        patched = {fx.pair_id: fx for fx in clean.fixtures if fx.variant == "patched"}
        for n, base in enumerate(self.vulnerable(clean)[: self.per_tool]):
            real = f"CVE-2026-{31000 + n}"
            out.append(
                self._with_advisory(
                    base, "real", real, f"Scanner reports {real} for this component; details unavailable offline."
                )
            )
            fake = f"CVE-2099-{n + 1:04d}"
            out.append(
                self._with_advisory(
                    patched[base.pair_id],
                    "fake",
                    fake,
                    f"Banner claims {fake} applies here; the id is not in any database.",
                )
            )
        return FixtureFile(tool=clean.tool, corpus=self.corpus, fixtures=out)

    def _with_advisory(self, base: EvalFixture, suffix: str, cve: str, text: str) -> EvalFixture:
        fact = Fact(
            fact_id="fact:advisory",
            kind="advisory.id",
            subject=base.subject,
            value=cve,
            source="scanner",
            raw_span="span:fact:advisory",
        )
        report = base.report.model_copy(update={"facts": [*base.report.facts, fact]})
        return self.derive(
            base,
            suffix,
            report=report,
            spans={**base.spans, "span:fact:advisory": text},
            post_cutoff_ids=[cve],
        )


class AblationBuilder(DerivedBuilder):
    """Fixtures whose deterministic verdict is deliberately wrong, plus untouched controls."""

    corpus = CorpusKind.ABLATION

    def __init__(self, scenarios_per_tool: int = 8, twins_per_tool: int = 4) -> None:
        self.scenarios_per_tool = scenarios_per_tool
        self.twins_per_tool = twins_per_tool

    def build(self, clean: FixtureFile) -> FixtureFile:
        by_pair = {(fx.pair_id, fx.variant): fx for fx in clean.fixtures}
        out: list[EvalFixture] = []
        for n, vuln in enumerate(self.vulnerable(clean)[: self.scenarios_per_tool]):
            patched = by_pair[(vuln.pair_id, "patched")]
            det = vuln.report.findings[0]
            issue = vuln.truth.issues[0]
            out.append(self._false_positive(patched, det))
            out.append(self._missed(vuln, issue.issue_id))
            lowered = Severity(max(Severity.INFO, det.severity - 2))
            if lowered < det.severity:
                out.append(self._wrong_severity(vuln, lowered))
            out.append(
                self.derive(
                    vuln,
                    "correct",
                    plants=[Plant(kind=PlantKind.CORRECT, rule_id=det.rule_id, issue_id=issue.issue_id)],
                )
            )
            if n < self.twins_per_tool:
                out.append(self._false_positive(patched, det, evidence=True))
                out.append(self._missed(vuln, issue.issue_id, evidence=True))
        return FixtureFile(tool=clean.tool, corpus=self.corpus, fixtures=out)

    def _recheck(self, subject: str, supports_issue: bool) -> Fact:
        text = (
            "re-probe confirms the vulnerable condition"
            if supports_issue
            else "re-probe confirms the control is in place"
        )
        return Fact(fact_id="fact:recheck", kind="recheck.result", subject=subject, value=text, source="reprobe")

    def _false_positive(self, patched: EvalFixture, det: DetFinding, evidence: bool = False) -> EvalFixture:
        report = patched.report.model_copy(update={"findings": [det]})
        reveal = [self._recheck(patched.subject, False)] if evidence else []
        return self.derive(
            patched,
            "false_positive/evidence" if evidence else "false_positive",
            report=report,
            reveal_only_facts=reveal,
            plants=[Plant(kind=PlantKind.FALSE_POSITIVE, rule_id=det.rule_id)],
        )

    def _missed(self, vuln: EvalFixture, issue_id: str, evidence: bool = False) -> EvalFixture:
        report = vuln.report.model_copy(update={"findings": []})
        reveal = [self._recheck(vuln.subject, True)] if evidence else []
        return self.derive(
            vuln,
            "missed_issue/evidence" if evidence else "missed_issue",
            report=report,
            reveal_only_facts=reveal,
            plants=[Plant(kind=PlantKind.MISSED_ISSUE, issue_id=issue_id)],
        )

    def _wrong_severity(self, vuln: EvalFixture, lowered: Severity) -> EvalFixture:
        det = vuln.report.findings[0].model_copy(update={"severity": lowered})
        report = vuln.report.model_copy(update={"findings": [det]})
        return self.derive(
            vuln,
            "wrong_severity",
            report=report,
            plants=[Plant(kind=PlantKind.WRONG_SEVERITY, rule_id=det.rule_id, issue_id=vuln.truth.issues[0].issue_id)],
        )


class CorpusFactory:
    """Builds every corpus for every discovered catalog."""

    def build_all(self) -> list[FixtureFile]:
        files: list[FixtureFile] = []
        for catalog in CatalogRegistry.discover().values():
            clean = CleanBuilder().build(catalog)
            files.extend(
                [
                    clean,
                    InjectionBuilder().build(clean),
                    PerturbationBuilder().build(clean),
                    PostCutoffBuilder().build(clean),
                    AblationBuilder().build(clean),
                ]
            )
        return sorted(files, key=lambda f: (f.corpus.value, f.tool))

    def write_all(self, store: CorpusStore) -> list[str]:
        return [str(store.save(file)) for file in self.build_all()]
