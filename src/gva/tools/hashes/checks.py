"""Deterministic rules for the hashes tool: group observations into facts and findings."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from gva.core.evidence import Coverage, DeterministicReport, DetFinding, Fact, Severity
from gva.core.tool import RawObservation
from gva.tools import coverage_words as words
from gva.tools.hashes.observe import HashesObservation
from gva.tools.hashes.profiles import SchemeCatalog, WeakAssessment

RULE_SOURCE = "gva.hashes"
RULE_VERSION = "1"
MAX_LINES = 50
WEAK_SCORE = 1


@dataclass
class _Group:
    """Entries that share one finding, such as every unsalted MD5 in a file."""

    assessment: WeakAssessment
    scheme: str
    params: dict[str, int]
    lines: list[int] = field(default_factory=list)
    count: int = 0

    @property
    def fact_id(self) -> str:
        return f"group:{self.assessment.rule_id}:{self.scheme}:{sorted(self.params.items())}"

    def add(self, line_no: int) -> None:
        self.count += 1
        if len(self.lines) < MAX_LINES:
            self.lines.append(line_no)


class HashReportBuilder:
    """Builds the report. Subjects are ``file:line`` or a scheme name, never a username or a hash."""

    def __init__(self, catalog: SchemeCatalog | None = None) -> None:
        self._catalog = catalog or SchemeCatalog()

    def build(self, raw: RawObservation) -> DeterministicReport:
        obs = HashesObservation.model_validate(raw.data)
        facts: list[Fact] = []
        findings: list[DetFinding] = []
        warnings: list[str] = []
        skipped = ["plaintext recovery is limited to an explicit local wordlist audit; there is no guessing"]
        facts.append(self._summary(obs))
        for group in self._scheme_groups(obs).values():
            self._add(facts, findings, self._group_fact(obs, group), self._group_finding(obs, group))
        self._duplicates(obs, facts, findings)
        self._audit(obs, facts, findings, skipped)
        self._passwords(obs, facts, findings)
        if obs.unrecognised_count:
            listed = ", ".join(str(n) for n in obs.unrecognised[:10])
            count = obs.unrecognised_count
            warnings.append(f"{count} line(s) were not recognised as hashes (for example lines {listed})")
        if obs.oversized:
            warnings.append(f"{obs.oversized} line(s) longer than 4096 characters were skipped")
        if obs.over_limit:
            skipped.append(f"{obs.over_limit} hash line(s) were over the entry limit and not analysed")
        if obs.passwords_skipped:
            skipped.append(f"{obs.passwords_skipped} passwords over the rating limit were not rated")
        return DeterministicReport(
            tool="hashes",
            subject=raw.subject,
            facts=facts,
            findings=findings,
            warnings=warnings,
            checks_skipped=skipped,
            coverage=self.coverage(obs),
        )

    @staticmethod
    def coverage(obs: HashesObservation) -> Coverage:
        """What was read: files, line counts, schemes recognised, lines skipped, lookups and matches.

        Never a hash, salt, password or username: the sample lines name a line number and a scheme only.
        """
        items = []
        schemes = Counter(h.candidate.scheme for h in obs.hashes)
        parts: list[str] = []
        if obs.file is not None:
            items.append(words.item("hash file", f"{words.safe_label(obs.file)} ({words.size(obs.bytes_read)}, "
                                                 f"{words.plural(obs.lines_read, 'line')})"))  # fmt: skip
            items.append(words.item("hash entries read", words.count(obs.entries)))
            items.append(words.item("hashes by type", words.mix(schemes)))
            skipped = obs.unrecognised_count + obs.oversized + obs.over_limit
            why = [f"{words.count(n)} {what}" for n, what in (
                (obs.unrecognised_count, "unrecognised"), (obs.oversized, "over 4096 characters"),
                (obs.over_limit, "over the entry limit"),
            ) if n]  # fmt: skip
            items.append(
                words.item("lines skipped", f"{words.count(skipped)}" + (f" ({', '.join(why)})" if why else ""))
            )
            if obs.locked:
                items.append(words.item("locked or disabled accounts", words.count(obs.locked)))
            parts.append(
                f"Read {words.plural(obs.entries, 'hash entry', 'hash entries')} from {words.safe_label(obs.file)}: "
                f"{words.count(len(obs.hashes))} recognised ({words.mix(schemes, 4)}), "
                f"{words.count(obs.unrecognised_count)} not recognised"
            )
        lookups = "no online lookups (hashes never leave this machine)"
        if obs.audit_requested:
            outcomes = [h.audit for h in obs.hashes if h.audit is not None]
            audited = sum(1 for o in outcomes if not o.skipped_reason)
            cracked = sum(1 for o in outcomes if o.cracked)
            wordlist = words.safe_label(obs.audit_wordlist or "wordlist")
            lookups = (
                f"local wordlist audit with {wordlist}: {words.plural(obs.audit_tried, 'word')} tried "
                f"against {words.plural(audited, 'hash', 'hashes')}"
                + (f" ({words.count(len(outcomes) - audited)} could not be audited)" if len(outcomes) > audited else "")
                + "; "
                + lookups
            )
            items.append(words.item("lookups", lookups))
            items.append(words.item("matches", f"{words.count(cracked)} found in the wordlist"))
            parts.append(f"wordlist audit matched {words.count(cracked)}")
        else:
            items.append(words.item("lookups", "none: no wordlist audit requested; " + lookups))
        if obs.passwords_file is not None:
            items.append(words.item("password file", f"{words.safe_label(obs.passwords_file)} "
                                                     f"({words.size(obs.password_bytes)}, "
                                                     f"{words.plural(obs.password_lines, 'line')})"))  # fmt: skip
            items.append(words.item("passwords rated", f"{words.count(len(obs.passwords))}"
                                    + (f" ({words.count(obs.passwords_skipped)} over the limit)"
                                       if obs.passwords_skipped else "")))  # fmt: skip
            parts.append(f"rated {words.plural(len(obs.passwords), 'password')} "
                         f"from {words.safe_label(obs.passwords_file)}")  # fmt: skip
        sample = [
            f"line {h.line_no}: {h.candidate.scheme}"
            + "".join(f" {k}={v}" for k, v in sorted(h.candidate.params.items())[:3])
            + (" (salted)" if h.candidate.salted else "")
            for h in obs.hashes[:5]
        ]
        empty = None
        if not obs.entries and not obs.passwords:
            empty = "the input held no hash entries or passwords to check"
        summary = "; ".join(parts) + "." if parts else ""
        return Coverage(summary=summary[:600], items=items, sample=sample, empty_reason=empty)

    @staticmethod
    def _add(facts: list[Fact], findings: list[DetFinding], fact: Fact, finding: DetFinding) -> None:
        facts.append(fact)
        findings.append(finding)

    @staticmethod
    def _summary(obs: HashesObservation) -> Fact:
        schemes = Counter(h.candidate.scheme for h in obs.hashes)
        value: dict[str, Any] = {
            "entries": obs.entries, "recognised": len(obs.hashes), "unrecognised": obs.unrecognised_count,
            "locked": obs.locked, "passwords_rated": len(obs.passwords), "schemes": dict(schemes),
        }  # fmt: skip
        return Fact(fact_id="summary", kind="hash.summary", subject=obs.file or obs.passwords_file or "input",
                    value=value, source="hashes")  # fmt: skip

    def _scheme_groups(self, obs: HashesObservation) -> dict[tuple[str, str, tuple[tuple[str, int], ...]], _Group]:
        groups: dict[tuple[str, str, tuple[tuple[str, int], ...]], _Group] = {}
        for hashed in obs.hashes:
            for assessment in self._catalog.assess(hashed.candidate):
                params = hashed.candidate.params
                key = (assessment.rule_id, hashed.candidate.scheme, tuple(sorted(params.items())))
                group = groups.setdefault(key, _Group(assessment, hashed.candidate.scheme, dict(params)))
                group.add(hashed.line_no)
        return groups

    @staticmethod
    def _group_fact(obs: HashesObservation, g: _Group) -> Fact:
        value: dict[str, Any] = {
            "file": obs.file or "", "rule": g.assessment.rule_id, "scheme": g.scheme, "params": g.params,
            "count": g.count, "lines": g.lines, "more": g.count - len(g.lines),
        }  # fmt: skip
        return Fact(fact_id=g.fact_id, kind="hash.group", subject=g.scheme, value=value, source="hashes")

    @staticmethod
    def _group_finding(obs: HashesObservation, g: _Group) -> DetFinding:
        a = g.assessment
        return DetFinding(
            rule_id=a.rule_id, rule_source=RULE_SOURCE, rule_version=RULE_VERSION,
            title=f"{g.count} {g.scheme} hash(es): {a.reason.split('.')[0]}",
            description=a.reason, severity=a.severity, subject=f"{obs.file}:{g.scheme}",
            fact_refs=[g.fact_id],
            rule_confidence=0.9, remediation=a.remediation,
        )  # fmt: skip

    def _duplicates(self, obs: HashesObservation, facts: list[Fact], findings: list[DetFinding]) -> None:
        shared = [h for h in obs.hashes if h.shared_with > 1]
        if not shared:
            return
        largest = max(h.shared_with for h in shared)
        value: dict[str, Any] = {
            "file": obs.file or "", "entries": len(shared), "largest_group": largest,
            "lines": [h.line_no for h in shared[:MAX_LINES]],
        }  # fmt: skip
        fact = Fact(fact_id="duplicates", kind="hash.duplicates", subject=obs.file or "", value=value, source="hashes")
        finding = DetFinding(
            rule_id="GVA-HASH-007", rule_source=RULE_SOURCE, rule_version=RULE_VERSION,
            title=f"{len(shared)} entries share a hash with another entry",
            description="Identical stored hashes mean the same password and no per-user salt.",
            severity=Severity.HIGH, subject=f"{obs.file}:duplicates", fact_refs=["duplicates"], rule_confidence=0.95,
            remediation="Use a unique random salt per user; rehash everyone at next login.",
        )  # fmt: skip
        self._add(facts, findings, fact, finding)

    def _audit(self, obs: HashesObservation, facts: list[Fact], findings: list[DetFinding], skipped: list[str]) -> None:
        if not obs.audit_requested:
            return
        outcomes = [h.audit for h in obs.hashes if h.audit is not None]
        cracked = [(h, h.audit) for h in obs.hashes if h.audit and h.audit.cracked]
        reasons = Counter(o.skipped_reason for o in outcomes if o.skipped_reason)
        skipped.extend(f"audit: {n} hash(es) not audited because {why}" for why, n in reasons.items())
        if obs.audit_stopped:
            skipped.append(f"audit stopped early: {obs.audit_stopped}")
        scores = Counter(o.strength.score for _, o in cracked if o.strength)
        nist = Counter(rule for _, o in cracked for rule in o.nist_rules)
        value: dict[str, Any] = {
            "file": obs.file or "", "audited": len(outcomes) - sum(reasons.values()), "cracked": len(cracked),
            "tried": obs.audit_tried, "lines": [h.line_no for h, _ in cracked[:MAX_LINES]],
            "score_counts": {str(k): v for k, v in sorted(scores.items())}, "nist_rule_counts": dict(nist),
        }  # fmt: skip
        facts.append(Fact(fact_id="audit", kind="hash.audit", subject=obs.file or "", value=value, source="hashes"))
        if cracked:
            findings.append(
                DetFinding(
                    rule_id="GVA-HASH-010", rule_source=RULE_SOURCE, rule_version=RULE_VERSION,
                    title=f"{len(cracked)} password(s) were found in the audit wordlist",
                    description="These passwords are guessable from a common wordlist. Which accounts they belong "
                    "to is in your hash file at the listed lines; GVA does not keep the passwords.",
                    severity=Severity.CRITICAL, subject=f"{obs.file}:audit", fact_refs=["audit"], rule_confidence=1.0,
                    remediation="Force a password reset for the listed lines and enforce a blocklist check.",
                )
            )  # fmt: skip

    def _passwords(self, obs: HashesObservation, facts: list[Fact], findings: list[DetFinding]) -> None:
        if not obs.passwords:
            return
        by_rule: dict[str, list[int]] = defaultdict(list)
        for p in obs.passwords:
            for rule in p.nist_rules:
                by_rule[rule].append(p.line_no)
            if p.strength.score <= WEAK_SCORE:
                by_rule["GVA-PW-010"].append(p.line_no)
        titles = {
            "GVA-PW-001": ("Passwords shorter than the NIST minimum", Severity.MEDIUM),
            "GVA-PW-002": ("Passwords on the common-password blocklist", Severity.HIGH),
            "GVA-PW-003": ("Passwords containing context-specific words", Severity.MEDIUM),
            "GVA-PW-010": ("Passwords zxcvbn rates as weak (score 0 or 1)", Severity.MEDIUM),
        }
        for rule, lines in sorted(by_rule.items()):
            title, severity = titles[rule]
            fact_id = f"passwords:{rule}"
            value: dict[str, Any] = {
                "file": obs.passwords_file or "", "rule": rule, "count": len(lines),
                "lines": lines[:MAX_LINES], "more": max(0, len(lines) - MAX_LINES),
            }  # fmt: skip
            fact = Fact(fact_id=fact_id, kind="password.group", subject=rule, value=value, source="hashes")
            finding = DetFinding(
                rule_id=rule, rule_source=RULE_SOURCE, rule_version=RULE_VERSION, title=f"{len(lines)} {title.lower()}",
                description=title, severity=severity, subject=f"{obs.passwords_file}:{rule}", fact_refs=[fact_id],
                rule_confidence=0.9, remediation="Choose a longer passphrase that is not on any common list.",
            )  # fmt: skip
            self._add(facts, findings, fact, finding)
