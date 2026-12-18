"""``correlate``: deterministic links between findings from different tools.

A link is a join on a key read from each finding's subject (a host, a certificate fingerprint or a
principal) plus a rule saying which kinds of findings must meet there. Titles and summaries are never
read, so text an attacker controls cannot create or steer a link. A link gets its own finding whose
severity is the highest member severity (or informational); members are never raised, lowered or
removed. A model may explain a link through the normal pipeline but can never add one.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from collections import defaultdict
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from gva.core.evidence import Coverage, DeterministicReport, DetFinding, Fact, Severity
from gva.core.findings import Claim, Finding, FindingSet, ReconciliationState, VerificationStatus
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.errors import ConfigError
from gva.intel.feeds.kev import CVE_RE
from gva.scope import SafetyTier
from gva.tools import coverage_words as words

if TYPE_CHECKING:
    from gva.core.run import RunContext

MAX_FINDINGS = 20_000
MAX_MEMBERS = 50
MAX_RULES_BYTES = 1_000_000
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
Glob = Annotated[str, Field(pattern=r"^[A-Za-z0-9*?_.-]{1,80}$")]


class CorrelationRule(BaseModel):
    """One correlation rule. See ``correlation_rules.toml`` for the file format."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]{0,39}$")
    title: str = Field(min_length=1, max_length=200)
    join: Literal["host", "cert", "principal"]
    requires: list[Annotated[list[Glob], Field(min_length=1, max_length=20)]] = Field(min_length=1, max_length=8)
    explain: str = Field(default="", max_length=500)
    min_members: int = Field(default=1, ge=1, le=MAX_MEMBERS)
    min_tools: int = Field(default=1, ge=1, le=20)
    severity: Literal["max", "info"] = "max"

    def in_group(self, rule_id: str, group: int) -> bool:
        """True when ``rule_id`` matches one of the globs of requirement group ``group``."""
        wanted = rule_id.upper()
        return any(fnmatchcase(wanted, glob.upper()) for glob in self.requires[group])

    def relevant(self, rule_id: str) -> bool:
        return any(self.in_group(rule_id, group) for group in range(len(self.requires)))

    def satisfied(self, members: list[Member]) -> bool:
        """Each requirement group needs its own distinct finding, plus the member and tool minimums."""
        if len(members) < self.min_members or len({m.tool for m in members}) < self.min_tools:
            return False
        size = len(self.requires)
        # Any ``size`` candidates per group are enough to find distinct representatives.
        options = [[m.fingerprint for m in members if self.in_group(m.rule_id, g)][:size] for g in range(size)]

        def place(group: int, used: frozenset[str]) -> bool:
            if group == size:
                return True
            return any(place(group + 1, used | {fp}) for fp in options[group] if fp not in used)

        return place(0, frozenset())


class RuleBook(BaseModel):
    """A correlation rules file: ``[[rule]]`` tables with unique ids."""

    model_config = ConfigDict(extra="forbid")

    rule: list[CorrelationRule] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def _unique_ids(self) -> RuleBook:
        ids = [r.id for r in self.rule]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        return self

    @classmethod
    def load(cls, path: Path | None = None) -> list[CorrelationRule]:
        """The shipped rules, or only the rules in ``path``. A bad file raises ``ConfigError``."""
        try:
            if path is None:
                text = files("gva.tools.scoring").joinpath("correlation_rules.toml").read_text(encoding="utf-8")
            else:
                if path.stat().st_size > MAX_RULES_BYTES:
                    raise ConfigError(f"correlation rules file {path} is too large")
                text = path.read_text(encoding="utf-8")
            data: dict[str, Any] = tomllib.loads(text)
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"cannot read correlation rules: {type(exc).__name__}: {exc}") from None
        try:
            return cls.model_validate(data).rule
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                for e in exc.errors(include_input=False, include_url=False)
            )
            raise ConfigError(f"invalid correlation rules: {problems}") from None


class JoinKeys:
    """Join keys from a finding's subject. Only the subject is read, never the title or summary."""

    @classmethod
    def extract(cls, finding: Finding) -> dict[str, set[str]]:
        return cls.from_subject(finding.subject)

    @classmethod
    def from_subject(cls, subject: str) -> dict[str, set[str]]:
        """``{"host": {...}}``, ``{"cert": {...}}``, ``{"principal": {...}}`` or ``{}`` for anything else."""
        text = subject.strip() if isinstance(subject, str) else ""
        if not text or len(text) > 2048 or not text.isprintable():
            return {}
        lowered = text.casefold()
        if lowered.startswith("cert:"):
            digest = lowered[5:].replace(":", "")
            return {"cert": {f"cert:{digest}"}} if SHA256_HEX.fullmatch(digest) else {}
        if lowered.startswith("principal:"):
            name = text[10:].strip().casefold()
            return {"principal": {f"principal:{name}"}} if 0 < len(name) <= 256 else {}
        host = cls.host(text)
        return {"host": {host}} if host else {}

    @staticmethod
    def host(text: str) -> str | None:
        """Normalise a URL, ``host:port``, ``[v6]:port``, bare host or IP. Single-label names are not hosts."""
        if "://" in text:
            try:
                candidate = urlsplit(text).hostname or ""
            except ValueError:
                return None
        elif text.startswith("["):
            end = text.find("]")
            if end == -1:
                return None
            candidate = text[1:end]
        elif text.count(":") == 1:
            candidate, _, port = text.partition(":")
            if not (port.isascii() and port.isdigit()):
                return None
        else:
            candidate = text
        candidate = candidate.strip().rstrip(".").casefold()
        if not candidate:
            return None
        try:
            return ipaddress.ip_address(candidate).compressed
        except ValueError:
            pass
        labels = candidate.split(".")
        if len(candidate) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels):
            return None
        return candidate


class Member(BaseModel):
    """The structured part of a finding that correlation uses."""

    fingerprint: str
    tool: str
    subject: str
    rule_id: str
    severity: Severity
    cves: list[str] = []


class CorrelationData(BaseModel):
    members: list[Member]
    rules: list[CorrelationRule]
    skipped: int = 0
    truncated: int = 0


class CorrelateInput(BaseModel):
    """Findings to correlate (usually from ``--findings FILE`` or ``--run ID``) and an optional rules file."""

    model_config = ConfigDict(extra="forbid")

    findings: FindingSet | None = None
    rules_file: Path | None = None


class CorrelateTool(Tool[CorrelateInput]):
    """Links findings that meet on the same host, certificate or principal. Passive, deterministic."""

    spec: ClassVar[ToolSpec] = ToolSpec(
        name="correlate",
        summary="Link findings from different tools that share a host, certificate or principal.",
        tier=SafetyTier.PASSIVE,
        input_model=CorrelateInput,
        consumes_findings=True,
    )
    SUBJECT: ClassVar[str] = "correlation"
    # Hypotheses a model could not support never anchor a deterministic link.
    IGNORED_STATES: ClassVar[frozenset[ReconciliationState]] = frozenset({ReconciliationState.LLM_ONLY_UNVERIFIED})

    async def collect(self, inputs: CorrelateInput, ctx: RunContext) -> RawObservation:
        findings = inputs.findings if inputs.findings is not None else ctx.findings_input
        if findings is None:
            raise ConfigError("correlate needs findings: use --findings FILE or --run ID.")
        progress = ctx.progress
        source = inputs.rules_file.name if inputs.rules_file is not None else "the shipped rules"
        await progress.stage(f"correlate: loading correlation rules from {source}")
        rules = RuleBook.load(inputs.rules_file)
        await progress.stage(
            f"correlate: reading {len(findings.findings)} findings for {len(rules)} rules",
            findings=len(findings.findings),
            rules=len(rules),
        )
        members: list[Member] = []
        skipped = 0
        async with progress.task("findings", len(findings.findings), "findings") as task:
            for finding in findings.findings:
                # Tool and rule only: a subject can be a full URL, so it is never shown.
                label = f"{finding.tool[:64]}:{(finding.rule_id or 'no rule')[:120]}"
                if not finding.rule_id or finding.state in self.IGNORED_STATES:
                    skipped += 1
                    await task.advance(item=label)
                    continue
                members.append(
                    Member(
                        fingerprint=finding.fingerprint[:64],
                        tool=finding.tool[:64],
                        subject=finding.subject[:2048],
                        rule_id=finding.rule_id[:120],
                        severity=finding.severity,
                        cves=[c for c in finding.cves[:50] if CVE_RE.match(c)],
                    )
                )
                await task.advance(item=label)
            await task.done(f"{len(members)} kept, {skipped} without a rule id or unverified")
        members = self._unique(members)  # sorted and deduplicated, so a cut never depends on input order
        truncated = max(len(members) - MAX_FINDINGS, 0)
        if truncated:
            await progress.warning(
                f"correlate: only the first {MAX_FINDINGS} findings are correlated; {truncated} left out"
            )
        data = CorrelationData(members=members[:MAX_FINDINGS], rules=rules, skipped=skipped, truncated=truncated)
        return RawObservation(
            tool=self.spec.name,
            subject=self.SUBJECT,
            data=data.model_dump(mode="json"),
            collected_at=datetime.now(UTC),
        )

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        data = CorrelationData.model_validate(raw.data)
        report = DeterministicReport(tool=self.spec.name, subject=raw.subject, facts=[], findings=[])
        if data.skipped:
            report.warnings.append(f"{data.skipped} finding(s) without a rule id or unverified were not correlated.")
        if data.truncated:
            report.warnings.append(
                f"Only the first {MAX_FINDINGS} findings were correlated; {data.truncated} were left out."
            )
        index: dict[tuple[str, str], list[Member]] = defaultdict(list)
        for member in self._unique(data.members):
            for kind, keys in JoinKeys.from_subject(member.subject).items():
                for key in keys:
                    index[(kind, key)].append(member)
        for rule in sorted(data.rules, key=lambda r: r.id):
            for kind, key in sorted(index):
                if kind != rule.join:
                    continue
                matched = [m for m in index[(kind, key)] if rule.relevant(m.rule_id)]
                if matched and rule.satisfied(matched):
                    self._link(rule, key, matched, report)
        report.coverage = self.coverage(data, index, report)
        return report

    @staticmethod
    def coverage(
        data: CorrelationData, index: dict[tuple[str, str], list[Member]], report: DeterministicReport
    ) -> Coverage:
        """Findings received, the tools they came from, join keys found, rules evaluated and links made."""
        members = CorrelateTool._unique(data.members)
        received = len(data.members) + data.skipped + data.truncated
        sources: dict[str, int] = {}
        for member in members:
            sources[member.tool] = sources.get(member.tool, 0) + 1
        keys: dict[str, int] = {}
        for kind, _ in index:
            keys[kind] = keys.get(kind, 0) + 1
        linked = {ref.rsplit(":", 1)[-1] for f in report.findings for ref in f.fact_refs}
        left_out = f"{words.count(data.skipped)} without a rule id or unverified"
        left_out += f", {words.count(data.truncated)} over the limit"
        links = f"{words.count(len(report.findings))} linking {words.plural(len(linked), 'finding')}"
        items = [
            words.item("findings received", words.count(received)),
            words.item("sources", words.mix(sources) if sources else "none"),
            words.item("findings correlated", f"{words.count(len(members))} ({left_out})"),
            words.item("join keys found", words.mix(keys) if keys else "none"),
            words.item("correlation rules evaluated", words.count(len(data.rules))),
            words.item("links made", links),
        ]
        summary = (
            f"Received {words.plural(received, 'finding')} from {words.plural(len(sources), 'tool')}; correlated "
            f"{words.count(len(members))} with {words.plural(len(data.rules), 'rule')} and made "
            f"{words.plural(len(report.findings), 'link')}."
        )
        empty = None if received else "no findings were given to correlate"
        return Coverage(summary=summary, items=items, empty_reason=empty)

    @staticmethod
    def _unique(members: list[Member]) -> list[Member]:
        """One member per fingerprint, chosen the same way whatever order the input came in."""
        ordered = sorted(members, key=lambda m: (m.fingerprint, m.subject, m.rule_id, m.tool, int(m.severity)))
        seen: set[str] = set()
        unique: list[Member] = []
        for member in ordered:
            if member.fingerprint not in seen:
                seen.add(member.fingerprint)
                unique.append(member)
        return unique

    def _link(self, rule: CorrelationRule, key: str, matched: list[Member], report: DeterministicReport) -> None:
        members = sorted(matched, key=lambda m: (-int(m.severity), m.fingerprint))
        if len(members) > MAX_MEMBERS:
            report.warnings.append(
                f"CORR-{rule.id} on {key}: {len(members)} findings matched; the link lists the first {MAX_MEMBERS}."
            )
            members = members[:MAX_MEMBERS]
        refs: list[str] = []
        for member in members:
            fact_id = f"CORR-{rule.id}:{key}:{member.fingerprint}"
            report.facts.append(
                Fact(
                    fact_id=fact_id,
                    kind="link_member",
                    subject=key,
                    value=member.fingerprint,
                    source=f"{member.tool}:{member.rule_id}",
                )
            )
            refs.append(fact_id)
        tools = sorted({m.tool for m in members})
        severity = Severity.INFO if rule.severity == "info" else max(m.severity for m in members)
        cves = sorted({c for m in members for c in m.cves})[:50]
        explain = f"{rule.explain} " if rule.explain else ""
        report.findings.append(
            DetFinding(
                rule_id=f"CORR-{rule.id}",
                rule_source="gva-correlate",
                rule_version="1",
                title=rule.title,
                description=f"{explain}{len(members)} linked finding(s) from: {', '.join(tools)}.",
                severity=severity,
                subject=key,
                fact_refs=refs,
                rule_confidence=0.9,
                cves=cves,
                remediation="Review the linked findings together; fixing one may not remove the combined risk.",
            )
        )

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """Links come only from joins: a claim about any other subject is refuted."""
        subjects = {f.subject.casefold() for f in report.findings}
        keys = JoinKeys.from_subject(claim.subject)
        normalised = {k for values in keys.values() for k in values} | {claim.subject.strip().casefold()}
        if subjects & normalised:
            return VerificationStatus.UNVERIFIABLE
        return VerificationStatus.REFUTED

    def instructions(self) -> str:
        return (
            "You are explaining deterministic links between findings from different tools. Each link was made by "
            "a join on a host, certificate or principal. Explain why the linked findings matter together. Never "
            "propose a new link, never change a member's severity, and never state an identifier, score or count "
            "that is not in the facts."
        )
