"""Turns parsed configs into a ``DeterministicReport``: facts for the rules involved, findings for each anomaly."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar

from gva.core.evidence import Coverage, DeterministicReport, DetFinding, Fact, Severity
from gva.core.progress_thread import ThreadProgress, ThreadTask
from gva.core.tool import RawObservation
from gva.tools import coverage_words as words
from gva.tools.config_audit.anomalies import AnalysisResult, Anomaly, FirewallAnalyzer
from gva.tools.config_audit.batfish import BatfishResult
from gva.tools.config_audit.model import FirewallPolicy, FwRule
from gva.tools.config_audit.parsers import IptablesParser, NftablesParser
from gva.tools.config_audit.sshd import SshdAuditor, SshdConfig, SshdIssue, SshdParser

MAX_WARNINGS = 50
RULE_SOURCE = "gva.config_audit"
RULE_VERSION = "1"


@dataclass
class ParsedFile:
    """One input file after parsing and analysis."""

    index: int
    name: str
    kind: str
    policy: FirewallPolicy | None = None
    sshd: SshdConfig | None = None
    anomalies: list[Anomaly] = field(default_factory=list)
    batfish_lines: dict[str, str] = field(default_factory=dict)
    issues: list[SshdIssue] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AnomalyRule:
    rule_id: str
    title: str
    severity: Severity
    remediation: str


def _printable(text: str, limit: int = 120) -> str:
    """A short, single-line, control-free copy of a config value for finding text."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text[: limit * 2])
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


class ConfigReportBuilder:
    """Parses every collected file, runs the analysers and writes the report.

    ``parse`` and ``report`` are separate so ``recheck`` and the evidence builder can reuse
    the parsed rules without repeating the analysis.
    """

    ANOMALY_RULES: ClassVar[dict[str, AnomalyRule]] = {
        "shadowing": AnomalyRule("GVA-FW-001", "Shadowed firewall rule", Severity.MEDIUM,
                                 "Reorder or remove the rule so it can take effect. Review before applying."),
        "redundancy": AnomalyRule("GVA-FW-002", "Redundant firewall rule", Severity.LOW,
                                  "Remove the rule unless it is kept on purpose, for example for counters."),
        "correlation": AnomalyRule("GVA-FW-003", "Order-dependent firewall rules", Severity.MEDIUM,
                                   "Make the intent explicit by splitting the rules or fixing their order."),
        "generalisation": AnomalyRule("GVA-FW-004", "Broad rule after an exception", Severity.LOW,
                                      "Confirm the specific rule is meant as an exception to the broader one."),
    }  # fmt: skip

    def __init__(self) -> None:
        self._sshd_auditor = SshdAuditor()

    def parse(self, raw: RawObservation, *, progress: ThreadProgress | None = None) -> list[ParsedFile]:
        """Parse and analyse every file. ``progress`` gets file names and counts only."""
        progress = progress or ThreadProgress()
        data: dict[str, Any] = raw.data
        with progress.task("checks", len(data["files"]), "files") as task:
            parsed = self._parse(data, task)
            found = sum(len(p.anomalies) + len(p.issues) for p in parsed)
            task.done(f"{found} anomalies and hardening gaps")
        return parsed

    def _parse(self, data: dict[str, Any], task: ThreadTask) -> list[ParsedFile]:
        analyzer = FirewallAnalyzer(max_rules_per_chain=int(data.get("max_rules_per_chain", 2000)))
        parsed: list[ParsedFile] = []
        batfish_done = False
        for index, item in enumerate(data["files"]):
            entry = ParsedFile(index=index, name=item["name"], kind=item["kind"])
            if entry.kind in ("iptables", "nftables"):
                parser = IptablesParser() if entry.kind == "iptables" else NftablesParser()
                entry.policy = parser.parse(item["text"])
                result: AnalysisResult = analyzer.analyse(entry.policy)
                entry.anomalies, entry.skipped = result.anomalies, result.skipped
                entry.warnings = entry.policy.warnings[:MAX_WARNINGS]
            elif entry.kind == "sshd":
                entry.sshd = SshdParser().parse(item["text"])
                entry.issues = self._sshd_auditor.audit(entry.sshd)
                entry.skipped = list(entry.sshd.skipped)
                entry.warnings = entry.sshd.warnings[:MAX_WARNINGS]
            elif entry.kind == "batfish" and not batfish_done:
                # Batfish answers for the whole snapshot at once, so its result hangs off the first file.
                bf = BatfishResult.model_validate(data.get("batfish") or {})
                entry.anomalies, entry.batfish_lines, entry.warnings = bf.anomalies, bf.lines, bf.warnings
                batfish_done = True
            parsed.append(entry)
            task.advance(item=entry.name, message=entry.kind)
        return parsed

    def report(self, raw: RawObservation, parsed: list[ParsedFile]) -> DeterministicReport:
        facts: dict[str, Fact] = {}
        findings: list[DetFinding] = []
        warnings: list[str] = []
        skipped = ["irrelevance analysis needs the network topology and is not performed"]
        for entry in parsed:
            facts[f"summary:{entry.index}"] = self._summary_fact(entry)
            for anomaly in entry.anomalies:
                findings.append(self._anomaly_finding(entry, anomaly, facts))
            for issue in entry.issues:
                findings.append(self._ssh_finding(entry, issue, facts))
            warnings.extend(f"{entry.name}: {w}" for w in entry.warnings)
            skipped.extend(f"{entry.name}: {s}" for s in entry.skipped)
        return DeterministicReport(
            tool="config",
            subject=raw.subject,
            facts=list(facts.values()),
            findings=findings,
            warnings=warnings,
            checks_skipped=skipped,
            coverage=self.coverage(raw, parsed),
        )

    def coverage(self, raw: RawObservation, parsed: list[ParsedFile]) -> Coverage:
        """Files read, the config type of each, settings and rules evaluated, checks run and skipped."""
        sizes = {i: len(str(f.get("text", "")).encode("utf-8", "replace")) for i, f in enumerate(raw.data["files"])}
        kinds: dict[str, int] = {}
        for entry in parsed:
            kinds[entry.kind] = kinds.get(entry.kind, 0) + 1
        items = [
            words.item(
                "files read",
                words.names((f"{e.name} ({e.kind}, {words.size(sizes.get(e.index, 0))})" for e in parsed), 6),
            ),
            words.item("config types", words.mix(kinds)),
        ]
        sample: list[str] = []
        firewalls = [e for e in parsed if e.policy is not None]
        if firewalls:
            rules = sum(e.policy.rule_count for e in firewalls if e.policy)
            chains = sum(len(e.policy.chains) for e in firewalls if e.policy)
            opaque = sum(1 for e in firewalls if e.policy for r in e.policy.rules() if r.opaque)
            items.append(words.item("firewall rules evaluated", f"{words.count(rules)} in "
                                    f"{words.plural(chains, 'chain')} ({words.count(opaque)} with matches "
                                    "the model cannot represent)"))  # fmt: skip
            items.append(words.item("firewall checks run", "shadowing, redundancy, correlation, generalisation"))
            for e in firewalls:
                for rule in list(e.policy.rules() if e.policy else [])[:2]:
                    sample.append(words.sample_line(f"{e.name}:{rule.line_no} {rule.text}"))
        sshd = [e for e in parsed if e.sshd is not None]
        if sshd:
            directives = sum(len(e.sshd.globals) for e in sshd if e.sshd)
            matches = sum(len(e.sshd.matches) for e in sshd if e.sshd)
            checks = len(SshdAuditor.CHECKS) + len(SshdAuditor.ALGORITHM_IDS) + 1
            items.append(words.item("sshd settings read", f"{words.count(directives)} global, "
                                    f"{words.plural(matches, 'Match block')}"))  # fmt: skip
            items.append(words.item("sshd checks run", f"{words.count(checks)} per file (CIS-style hardening, "
                                    "weak ciphers, MACs and key exchange, Match overrides)"))  # fmt: skip
            for e in sshd:
                for d in (e.sshd.globals if e.sshd else [])[:3]:
                    sample.append(words.sample_line(f"{e.name}:{d.line_no} {d.keyword} {d.value}"))
        if any(e.kind == "batfish" for e in parsed):
            items.append(words.item("Batfish", "ran on the batfish files" if raw.data.get("batfish") else "not run"))
        skipped = sum(len(e.skipped) for e in parsed)
        items.append(words.item("checks skipped", f"{words.count(skipped + 1)} (irrelevance analysis always)"))
        found = sum(len(e.anomalies) + len(e.issues) for e in parsed)
        summary = (
            f"Read {words.plural(len(parsed), 'config file')} ({words.mix(kinds, 4)}) and found "
            f"{words.count(found)} anomalies or hardening gaps."
        )
        empty = None if parsed else "no config file was read"
        return Coverage(summary=summary, items=items, sample=sample, empty_reason=empty)

    @staticmethod
    def _summary_fact(entry: ParsedFile) -> Fact:
        counts: dict[str, int] = {"anomalies": len(entry.anomalies), "warnings": len(entry.warnings)}
        if entry.policy is not None:
            counts.update(rules=entry.policy.rule_count, chains=len(entry.policy.chains))
        if entry.sshd is not None:
            counts.update(
                directives=len(entry.sshd.globals), match_blocks=len(entry.sshd.matches), issues=len(entry.issues)
            )
        return Fact(
            fact_id=f"summary:{entry.index}", kind="config.summary", subject=entry.name,
            value={"format": entry.kind, **counts}, source=entry.kind,
        )  # fmt: skip

    def _rule_fact(self, entry: ParsedFile, rule_id: str, facts: dict[str, Fact]) -> str:
        fact_id = f"fw:{entry.index}:{rule_id}"
        if fact_id in facts:
            return fact_id
        rule: FwRule | None = entry.policy.find(rule_id) if entry.policy else None
        value: dict[str, Any] = {"file": entry.name, "rule_id": rule_id}
        if rule is not None:
            value.update(table=rule.table, chain=rule.chain, position=rule.position, action=rule.action,
                         line_no=rule.line_no, opaque=rule.opaque)  # fmt: skip
        else:
            # A Batfish line: its text is untrusted and travels as a quarantined span, not in the fact.
            value["source"] = "batfish"
        facts[fact_id] = Fact(fact_id=fact_id, kind="fw.rule", subject=rule_id, value=value, source=entry.kind)
        return fact_id

    def _anomaly_finding(self, entry: ParsedFile, anomaly: Anomaly, facts: dict[str, Fact]) -> DetFinding:
        rule = self.ANOMALY_RULES[anomaly.kind]
        refs = [self._rule_fact(entry, rid, facts) for rid in anomaly.rule_ids]
        severity = rule.severity
        main = entry.policy.find(anomaly.rule_ids[0]) if entry.policy else None
        if anomaly.kind == "shadowing" and main is not None and main.verdict == "deny":
            severity = Severity.HIGH  # a block that never fires leaves traffic through
        return DetFinding(
            rule_id=rule.rule_id,
            rule_source=RULE_SOURCE,
            rule_version=RULE_VERSION,
            title=f"{rule.title}: {anomaly.rule_ids[0]}",
            description=anomaly.detail,
            severity=severity,
            subject=f"{entry.name}:{anomaly.rule_ids[0]}",
            fact_refs=refs,
            rule_confidence=0.95 if entry.kind != "batfish" else 0.9,
            remediation=rule.remediation,
        )

    @staticmethod
    def _ssh_finding(entry: ParsedFile, issue: SshdIssue, facts: dict[str, Fact]) -> DetFinding:
        fact_id = f"ssh:{entry.index}:{issue.check_id}:{issue.directive}:{len(facts)}"
        facts[fact_id] = Fact(
            fact_id=fact_id, kind="ssh.directive", subject=issue.directive,
            value={"file": entry.name, "observed": issue.observed, "expected": issue.expected,
                   "lines": issue.source_lines, "defaulted": issue.defaulted},
            source="sshd",
        )  # fmt: skip
        how = "the OpenSSH default is in effect" if issue.defaulted else "it is set in the file"
        observed = _printable(issue.observed)
        return DetFinding(
            rule_id=issue.check_id,
            rule_source="gva.config_audit.sshd",
            rule_version=RULE_VERSION,
            title=issue.title,
            description=f"{issue.directive}: observed {observed!r}, expected {issue.expected} ({how}).",
            severity=issue.severity,
            subject=f"{entry.name}:{issue.directive}",
            fact_refs=[fact_id],
            rule_confidence=0.6 if issue.defaulted else 0.9,
            remediation=f"Set {issue.directive} to {issue.expected} and reload sshd after testing.",
        )
