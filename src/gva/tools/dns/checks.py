"""Deterministic DNS rules: the base class, the emitter and the general checks.

Mail checks live in ``mailchecks.py`` and DNSSEC in ``dnssec.py``. Every check reads a
``DnsObservation`` and writes facts and findings through one ``Emitter``, so fact IDs
stay unique and every finding points at facts that exist.
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, Fact, Severity
from gva.tools.dns.coverage import DnsCoverage
from gva.tools.dns.observation import DnsObservation
from gva.tools.dns.spf import SpfAnalysis, SpfParser

RULE_VERSION = "1"


class Emitter:
    """Collects facts and findings for one report."""

    def __init__(self, tool: str, subject: str) -> None:
        self.tool = tool
        self.subject = subject
        self.facts: dict[str, Fact] = {}
        self.findings: list[DetFinding] = []

    def fact(
        self, fact_id: str, kind: str, value: Any, source: str, subject: str | None = None, raw: bool = False
    ) -> str:
        """Add a fact (first one wins) and return its ID. ``raw`` marks that attacker text backs it."""
        if fact_id not in self.facts:
            self.facts[fact_id] = Fact(
                fact_id=fact_id,
                kind=kind,
                subject=subject or self.subject,
                value=value,
                source=source,
                raw_span=fact_id if raw else None,
            )
        return fact_id

    def finding(
        self,
        rule_id: str,
        rule_source: str,
        title: str,
        severity: Severity,
        refs: list[str],
        description: str = "",
        remediation: str = "",
        confidence: float = 1.0,
        subject: str | None = None,
        cwe: str | None = None,
    ) -> None:
        self.findings.append(
            DetFinding(
                rule_id=rule_id,
                rule_source=rule_source,
                rule_version=RULE_VERSION,
                title=title,
                description=description,
                severity=severity,
                subject=subject or self.subject,
                fact_refs=refs,
                rule_confidence=confidence,
                remediation=remediation,
                cwe=cwe,
            )
        )


class Check(ABC):
    """One family of rules. ``run`` must be pure."""

    @abstractmethod
    def run(self, obs: DnsObservation, out: Emitter) -> None:
        """Read ``obs``, write facts and findings to ``out``."""


class RecordsCheck(Check):
    """Records the basic answers as facts so other facts and the LLM can cite them."""

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        value: dict[str, Any] = {r: obs.of(r) for r in ("A", "AAAA", "NS", "MX", "SOA", "CAA") if obs.of(r)}
        value["txt_count"] = len(obs.of("TXT"))
        value["statuses"] = {k: v for k, v in obs.statuses.items() if v != "ok"}
        if obs.ptr:
            value["ptr"] = obs.ptr
        out.fact("dns:records", "dns_records", value, "dns")
        if obs.of("TXT") and any(not t.lower().startswith("v=spf1") for t in obs.of("TXT")):
            out.fact("dns:txt", "dns_txt", {"count": len(obs.of("TXT"))}, "dns", raw=True)


class SpfCheck(Check):
    """SPF presence, lookup budget and the strength of the final ``all`` (RFC 7208)."""

    SRC = "RFC 7208"

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        analysis = SpfParser().evaluate(obs.domain, obs.spf)
        if obs.status_of("TXT") in {"timeout", "servfail", "refused", "error"}:
            obs.warnings.append("TXT query failed, SPF not evaluated")
            return
        ref = out.fact("dns:spf", "dns_spf", self._value(analysis), "dns", raw=analysis.present)
        mail_domain = bool(obs.of("MX"))
        if not analysis.present:
            out.finding(
                "GVA-DNS-SPF-001",
                self.SRC,
                "No SPF record",
                Severity.MEDIUM if mail_domain else Severity.LOW,
                [ref],
                remediation="Publish a v=spf1 record that ends in -all (or v=spf1 -all if the domain sends no mail).",
            )
            return
        if analysis.multiple_records:
            out.finding(
                "GVA-DNS-SPF-002",
                self.SRC,
                "Multiple SPF records",
                Severity.MEDIUM,
                [ref],
                "Several v=spf1 records make SPF evaluation fail with permerror.",
                "Merge them into one record.",
            )
            return
        if analysis.over_limit:
            out.finding(
                "GVA-DNS-SPF-003",
                self.SRC,
                "SPF needs more than 10 DNS lookups",
                Severity.MEDIUM,
                [ref],
                f"The include tree needs {analysis.lookups} lookups; receivers stop at 10 and return permerror.",
                "Flatten includes or remove unused senders.",
            )
        if analysis.void_lookups > SpfParser.MAX_VOIDS:
            out.finding(
                "GVA-DNS-SPF-004",
                self.SRC,
                "SPF has more than 2 void lookups",
                Severity.LOW,
                [ref],
                f"{analysis.void_lookups} lookups returned nothing.",
                "Remove mechanisms that point at empty names.",
            )
        grades = {
            "+": ("GVA-DNS-SPF-005", "SPF ends in +all (allows anyone)", Severity.HIGH),
            "?": ("GVA-DNS-SPF-006", "SPF ends in ?all (neutral)", Severity.MEDIUM),
            "~": ("GVA-DNS-SPF-007", "SPF ends in ~all (softfail)", Severity.LOW),
        }
        if analysis.all_qualifier in grades:
            rule, title, severity = grades[analysis.all_qualifier]
            out.finding(
                rule,
                self.SRC,
                title,
                severity,
                [ref],
                remediation="End the record with -all once all senders are listed.",
            )
        elif analysis.all_qualifier is None and not analysis.truncated:
            out.finding(
                "GVA-DNS-SPF-012",
                self.SRC,
                "SPF has no terminating all or redirect",
                Severity.LOW,
                [ref],
                "Without all, unmatched senders get the default neutral result.",
            )
        if analysis.uses_ptr:
            out.finding(
                "GVA-DNS-SPF-008",
                self.SRC,
                "SPF uses the deprecated ptr mechanism",
                Severity.LOW,
                [ref],
                remediation="Replace ptr with ip4/ip6 or include.",
            )
        if analysis.ip4_addresses >= 2**16 or analysis.ip6_addresses >= 2**64:
            out.finding(
                "GVA-DNS-SPF-009",
                self.SRC,
                "SPF authorises a very large address range",
                Severity.LOW,
                [ref],
                f"{analysis.ip4_addresses} IPv4 addresses are authorised.",
            )
        if analysis.errors:
            out.finding(
                "GVA-DNS-SPF-010",
                self.SRC,
                "SPF has syntax or reference errors",
                Severity.LOW,
                [ref],
                f"{len(analysis.errors)} problem(s) found by the parser.",
            )
        if analysis.truncated:
            obs.warnings.append("SPF include tree was cut short (depth or fetch limit)")

    @staticmethod
    def _value(a: SpfAnalysis) -> dict[str, Any]:
        return {
            "present": a.present,
            "record_count": len(a.records) if not a.multiple_records else 2,
            "lookups": a.lookups,
            "void_lookups": a.void_lookups,
            "ip4_addresses": a.ip4_addresses,
            "ip6_addresses": str(a.ip6_addresses),
            "all": (a.all_qualifier or "") + ("all" if a.all_qualifier else ""),
            "includes": a.includes[:50],
            "uses_ptr": a.uses_ptr,
            "truncated": a.truncated,
            "loop": a.loop,
            "errors": len(a.errors),
        }


class ZoneTransferCheck(Check):
    """AXFR against each name server address (RFC 5936). An allowed transfer is a real leak."""

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        for attempt in obs.axfr:
            fid = f"dns:axfr:{attempt.get('ns', '?')}:{attempt.get('ip', '?')}"
            ref = out.fact(
                fid,
                "dns_axfr",
                {k: attempt[k] for k in ("ns", "ip", "status", "record_count", "truncated") if k in attempt},
                "axfr",
            )
            if attempt.get("status") == "allowed":
                out.finding(
                    "GVA-DNS-AXFR-001",
                    "RFC 5936",
                    "Zone transfer allowed",
                    Severity.HIGH,
                    [ref],
                    f"{attempt.get('ns')} ({attempt.get('ip')}) handed over {attempt.get('record_count')} records "
                    "to an unauthenticated client.",
                    "Restrict AXFR to secondary servers by IP or TSIG.",
                    subject=out.subject,
                )


class DelegationCheck(Check):
    """Name server health: lame delegations and thin redundancy.

    A name server we did not contact because its address is out of scope (or port 53 is
    not allowed) is unknown, not lame.
    """

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        ns = obs.of("NS")
        if not ns:
            return
        # Only name servers the collector actually looked up are judged (it caps how many it asks about).
        looked_up = {**obs.ns_addresses, **obs.ns_resolved}
        resolved = {n: looked_up[n] for n in ns if n in looked_up}
        ref = out.fact("dns:delegation", "dns_delegation", {
            "ns": ns, "addresses": resolved, "authoritative": dict(obs.ns_authoritative),
            "not_contacted": sorted(set(obs.ns_out_of_scope)),
        }, "dns")  # fmt: skip
        lame = [n for n in ns if n in resolved and (not resolved[n] or obs.ns_authoritative.get(n) is False)]
        if lame:
            out.finding(
                "GVA-DNS-DELEG-001",
                "RFC 1034",
                "Lame delegation",
                Severity.MEDIUM,
                [ref],
                f"{len(lame)} of {len(ns)} listed name servers have no address or do not answer authoritatively.",
                "Fix or remove the broken NS records.",
                confidence=0.9,
            )
        v4 = [ipaddress.ip_address(ip) for ips in resolved.values() for ip in ips if self._is_v4(ip)]
        if len(ns) == 1 or (len(v4) > 1 and len({int(ip) >> 8 for ip in v4}) == 1):
            out.finding(
                "GVA-DNS-DELEG-002",
                "RFC 2182",
                "Name servers are not diverse",
                Severity.LOW,
                [ref],
                "A single name server, or every server in one /24, is one failure away from an outage.",
            )
        if obs.ns_cname:
            out.finding(
                "GVA-DNS-DELEG-003",
                "RFC 2181",
                "NS record points at a CNAME",
                Severity.LOW,
                [ref],
                f"{len(obs.ns_cname)} name server name(s) are aliases, which RFC 2181 forbids.",
            )

    @staticmethod
    def _is_v4(value: str) -> bool:
        try:
            return ipaddress.ip_address(value).version == 4
        except ValueError:
            return False


class CaaCheck(Check):
    """Certificate issuance restrictions (RFC 8659)."""

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        if obs.status_of("CAA") in {"timeout", "servfail", "refused", "error"}:
            return
        ref = out.fact("dns:caa", "dns_caa", {"records": obs.of("CAA")}, "dns")
        if not obs.of("CAA"):
            out.finding(
                "GVA-DNS-CAA-001",
                "RFC 8659",
                "No CAA record",
                Severity.INFO,
                [ref],
                "Any certificate authority may issue for this domain.",
                "Publish CAA records naming your CAs.",
            )


class CheckSuite:
    """Runs every check in a fixed order and builds the report."""

    def __init__(self, checks: list[Check] | None = None) -> None:
        from gva.tools.dns.dnssec import DnssecCheck
        from gva.tools.dns.mailchecks import DkimCheck, DmarcCheck, MtaStsCheck

        self.checks = checks or [
            RecordsCheck(), SpfCheck(), DmarcCheck(), DkimCheck(), MtaStsCheck(),
            DnssecCheck(), ZoneTransferCheck(), DelegationCheck(), CaaCheck(),
        ]  # fmt: skip

    def run(self, obs: DnsObservation, tool: str = "dns") -> DeterministicReport:
        out = Emitter(tool, obs.domain)
        skipped: list[str] = list(obs.skipped)
        if obs.nonexistent():
            # Only the raw answers are recorded; every "no X record" rule would be a false positive.
            RecordsCheck().run(obs, out)
            skipped.append("record_checks_nxdomain")
            return DeterministicReport(
                tool=tool,
                subject=obs.domain,
                facts=list(out.facts.values()),
                findings=[],
                warnings=list(obs.warnings),
                checks_skipped=skipped,
                coverage=DnsCoverage().build(obs),
            )
        for check in self.checks:
            check.run(obs, out)
        if not obs.axfr_attempted and "zone_transfer" not in skipped:
            skipped.append("zone_transfer")
        if not obs.dkim_probed:
            skipped.append("dkim_probe")
        if not obs.mta_sts_checked:
            skipped.append("mta_sts")
        return DeterministicReport(
            tool=tool,
            subject=obs.domain,
            facts=list(out.facts.values()),
            findings=out.findings,
            warnings=list(obs.warnings),
            checks_skipped=skipped,
            coverage=DnsCoverage().build(obs),
        )
