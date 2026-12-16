"""Checks every claim a model makes before GVA accepts it.

A claim is rejected (``ModelRetry`` with the list of problems) when it cites evidence that is
not in the pack, names a CVE/CWE/CPE/ATT&CK/GHSA identifier found in neither the pack nor
intel, names a real (non-placeholder) host outside the scope, recommends deprecated advice,
or carries shell-like command text. A ``DISPUTE`` must cite facts that exist; ``ADD`` and
``REFINE`` must carry a claim. A claim with no evidence refs is allowed but later kept as a
hypothesis.

Pydantic AI reads the annotations of these methods at runtime (they are registered as output
validators), so the model types are imported for real, not only for type checking.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator, Sequence
from typing import TYPE_CHECKING, Any, ClassVar, TypeVar

from pydantic import BaseModel
from pydantic_ai import ModelRetry

from gva.core.evidence import DetFinding, EvidencePack
from gva.core.findings import BlindAnalysis, Claim, Reconciliation, Stance
from gva.errors import GVAError
from gva.llm.quarantine import Normaliser

if TYPE_CHECKING:
    from gva.intel.lookup import IntelLookup
    from gva.intel.standards import Standards
    from gva.scope import ScopeGuard

OutputT = TypeVar("OutputT", bound=BaseModel)


class ClaimValidator:
    """Validates model output against one evidence pack, the scope, the standards table and intel."""

    # Identifiers a model may only repeat, never invent.
    IDENTIFIER_PATTERNS: ClassVar[dict[str, re.Pattern[str]]] = {
        "cve": re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
        "cwe": re.compile(r"CWE-\d+", re.IGNORECASE),
        "cpe": re.compile(r"cpe:2\.3:[^\s]+", re.IGNORECASE),
        "attack": re.compile(r"\bT\d{4}(\.\d{3})?\b"),
        "ghsa": re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}"),
    }

    # Placeholders issued by the pseudonymiser, e.g. «host:3». Every «...» token is checked.
    PLACEHOLDER: ClassVar[re.Pattern[str]] = re.compile(r"«[^«»]{0,40}»")

    # Address candidates only: each match is confirmed with ``ipaddress`` before it counts.
    IPV4: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
    IPV6: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")

    # Dotted names ending in an alphabetic label. Unicode letters are allowed so IDN hosts
    # such as "bücher.example.net" are caught whole, not as a shorter ASCII tail.
    HOSTNAME: ClassVar[re.Pattern[str]] = re.compile(
        r"(?<![\w.-])(?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_]{2,63}(?![\w-])"
    )

    # Last labels that mean "file name", not "host" (index.html, app.min.js, web.config).
    # Only suffixes that are not real top-level domains, so "evil.sh" still counts as a host.
    FILE_SUFFIXES: ClassVar[frozenset[str]] = frozenset(
        "html htm xhtml php asp aspx jsp js mjs cjs ts tsx jsx css scss json xml yaml yml toml ini conf cfg "
        "config txt log bak old tmp swp pem crt cer csr der exe dll jar war gz tgz sql csv env lock htaccess".split()
    )

    # How much of the problem list goes back to the model in one retry, and how much of any
    # model-supplied text is quoted in a problem line.
    MAX_PROBLEMS_SHOWN: ClassVar[int] = 20
    MAX_QUOTE: ClassVar[int] = 60

    def __init__(self, pack: EvidencePack, guard: ScopeGuard, standards: Standards, intel: IntelLookup) -> None:
        self._guard = guard
        self._standards = standards
        self._intel = intel
        self._fact_ids = {fact.fact_id for fact in pack.facts}
        self._evidence_ids = self._fact_ids | set(pack.spans)
        self._placeholders = set(pack.pseudonyms)
        # model_dump leaves the pseudonym originals out, so only what the model saw counts.
        self._known = self._identifiers(self._strings(pack.model_dump(mode="json")))
        # Scope answers per host, so a host repeated across claims is asked about once.
        self._host_allowed: dict[str, bool] = {}

    def check_claim(self, claim: Claim) -> list[str]:
        """Every problem with one claim, as human-readable lines. Empty means the claim is fine."""
        return self._claim_problems(claim, self._known)

    def validate_blind(self, out: BlindAnalysis) -> BlindAnalysis:
        """Output validator for the blind agent. Raises ``ModelRetry`` listing the problems."""
        problems = self._text_problems("reasoning", out.reasoning, self._known)
        for number, claim in enumerate(out.claims, 1):
            problems += [f"claim {number}: {p}" for p in self._claim_problems(claim, self._known)]
        return self._accept(out, problems)

    def validate_reconcile(self, out: Reconciliation, det_findings: Sequence[DetFinding] = ()) -> Reconciliation:
        """Output validator for the reconcile agent. Raises ``ModelRetry`` listing the problems.

        ``det_findings`` are the deterministic findings the model was shown: identifiers in them
        count as known, and a stance must target one of their rule IDs. Without them, targets
        are not judged here (the aggregator ignores stances on unknown rules anyway).
        """
        known = self._known | self._identifiers(self._strings([f.model_dump(mode="json") for f in det_findings]))
        rule_ids = {finding.rule_id for finding in det_findings}
        problems = self._text_problems("reasoning", out.reasoning, known)
        for number, item in enumerate(out.items, 1):
            found = self._text_problems("reasoning", item.reasoning, known)
            found += self._text_problems("target_subject", item.target_subject or "", known)
            found += [
                f"cites {self._quote(cited)}, which is not a fact ID in the evidence"
                for cited in item.cited_fact_ids
                if cited not in self._fact_ids
            ]
            if item.stance is Stance.DISPUTE and not item.cited_fact_ids:
                found.append("disputes a finding without citing a contradicting fact ID")
            if item.stance in (Stance.ADD, Stance.REFINE) and item.claim is None:
                found.append(f"is {item.stance.value} but carries no claim")
            if rule_ids and item.target_rule_id is not None and item.target_rule_id not in rule_ids:
                found.append(f"targets rule {self._quote(item.target_rule_id)}, which is not a finding you were shown")
            if item.claim is not None:
                found += [f"claim: {p}" for p in self._claim_problems(item.claim, known)]
            problems += [f"item {number}: {p}" for p in found]
        return self._accept(out, problems)

    def _claim_problems(self, claim: Claim, known: set[str]) -> list[str]:
        """``check_claim`` with a chosen set of known identifiers (reconcile adds the findings' ones)."""
        problems = [
            f"evidence_refs: {self._quote(ref)} is not a fact or span ID in the evidence"
            for ref in claim.evidence_refs
            if ref not in self._evidence_ids
        ]
        fields = {
            "reasoning": claim.reasoning,
            "subject": claim.subject,
            "title": claim.title,
            "remediation": claim.remediation,
        }
        for field, text in fields.items():
            problems += self._text_problems(field, text, known)
        deprecated = self._standards.deprecated_advice(claim.remediation)
        if deprecated:
            problems.append(f"remediation: recommends deprecated practice ({', '.join(deprecated)})")
        return problems

    def _text_problems(self, field: str, text: str, known: set[str]) -> list[str]:
        """Command drift, invented identifiers, unknown placeholders and out-of-scope hosts in one field."""
        if not text:
            return []
        problems = [
            f"{field}: contains instruction or command text ({self._quote(match.group(0))})"
            for pattern in Normaliser.INSTRUCTION_PATTERNS
            if (match := pattern.search(text))
        ]
        for identifier in sorted(self._identifiers([text]) - known):
            kind, value = identifier.split(":", 1)
            if not self._known_to_intel(kind, value):
                problems.append(f"{field}: names {value[: self.MAX_QUOTE]}, which is in neither the evidence nor intel")
        for token in dict.fromkeys(self.PLACEHOLDER.findall(text)):
            if token not in self._placeholders:
                problems.append(f"{field}: uses placeholder {self._quote(token)}, which is not in the evidence")
        # Placeholders are blanked out first so their insides are never mistaken for hosts.
        for host in dict.fromkeys(self._hosts(self.PLACEHOLDER.sub(" ", text))):
            if not self._in_scope(host):
                problems.append(
                    f"{field}: names host {self._quote(host)} outside the scope; "
                    "refer to hosts only by the «…» placeholders in the evidence"
                )
        return problems

    def _identifiers(self, texts: Iterable[str]) -> set[str]:
        """Every identifier in ``texts`` as ``"kind:VALUE"``, upper-cased so case never matters."""
        found: set[str] = set()
        for text in texts:
            for kind, pattern in self.IDENTIFIER_PATTERNS.items():
                for match in pattern.finditer(text):
                    value = match.group(0).rstrip(".,;)]}'\"").upper()
                    found.add(f"{kind}:{value}")
        return found

    def _known_to_intel(self, kind: str, value: str) -> bool:
        """Ask intel about the kinds it knows; CPE and GHSA IDs must come from the evidence itself."""
        try:
            if kind == "cve":
                return self._intel.has_cve(value)
            if kind == "cwe":
                return self._intel.has_cwe(value)
            if kind == "attack":
                return self._intel.has_attack(value)
        except GVAError:
            # A broken or missing intel store vouches for nothing.
            return False
        return False

    def _hosts(self, text: str) -> Iterator[str]:
        """Real IP addresses and hostnames named in ``text``."""
        for match in self.IPV4.finditer(text):
            if self._is_ip(match.group(0)):
                yield match.group(0)
        for match in self.IPV6.finditer(text):
            # A digit is required so words like "add::" or "std::" never count.
            if any(ch.isdigit() for ch in match.group(0)) and self._is_ip(match.group(0)):
                yield match.group(0)
        for match in self.HOSTNAME.finditer(text):
            if match.group(0).rsplit(".", 1)[-1].lower() not in self.FILE_SUFFIXES:
                yield match.group(0)

    def _in_scope(self, host: str) -> bool:
        if host not in self._host_allowed:
            try:
                self._guard.check_target(host)
                self._host_allowed[host] = True
            except (GVAError, ValueError):
                # Refused, or not even a parseable target: either way the model may not name it.
                self._host_allowed[host] = False
        return self._host_allowed[host]

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True

    @classmethod
    def _strings(cls, value: Any) -> Iterator[str]:
        """Every string inside a JSON-like value, so identifiers are matched per string, never across two."""
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for key, item in value.items():
                yield str(key)
                yield from cls._strings(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from cls._strings(item)
        elif value is not None:
            yield str(value)

    @classmethod
    def _quote(cls, text: str) -> str:
        """Quote model-supplied text for a problem line, cut short so hostile input stays small."""
        if len(text) > cls.MAX_QUOTE:
            text = text[: cls.MAX_QUOTE] + "…"
        return repr(text)

    @classmethod
    def _accept(cls, out: OutputT, problems: list[str]) -> OutputT:
        """Return ``out`` untouched, or send the model back with the first problems listed."""
        if not problems:
            return out
        shown = problems[: cls.MAX_PROBLEMS_SHOWN]
        lines = [
            "GVA rejected this answer. Fix every problem below and answer again. Cite only fact and span IDs "
            "from the evidence, refer to hosts only by their «…» placeholders, name identifiers only if they "
            "appear in the evidence, and never include commands.",
            *(f"- {line[:240]}" for line in shown),
        ]
        if len(problems) > len(shown):
            lines.append(f"- ...and {len(problems) - len(shown)} more problems")
        raise ModelRetry("\n".join(lines))
