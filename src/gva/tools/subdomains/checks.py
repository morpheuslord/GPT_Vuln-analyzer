"""Deterministic subdomain rules. A takeover is only ever claimed from a fingerprint match."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import Counter

from gva.core.evidence import DeterministicReport, Severity
from gva.tools.dns.checks import Emitter
from gva.tools.subdomains.coverage import SubdomainCoverage
from gva.tools.subdomains.observation import SubdomainObservation

MAX_HOST_FACTS = 1000


class SubdomainCheck(ABC):
    """One family of rules. ``run`` must be pure."""

    @abstractmethod
    def run(self, obs: SubdomainObservation, out: Emitter) -> None:
        """Read ``obs``, write facts and findings to ``out``."""


class HostFactsCheck(SubdomainCheck):
    """A fact per confirmed host plus one summary, so claims have something to cite."""

    def run(self, obs: SubdomainObservation, out: Emitter) -> None:
        live = [h for h in obs.hosts if h.status == "resolved"]
        origins = Counter(h.origin for h in live)
        out.fact("sub:summary", "subdomain_summary", {
            "candidates": obs.candidate_count, "confirmed": len(live), "by_origin": dict(origins),
            "unconfirmed_guesses": obs.unconfirmed, "ct_names": len(obs.ct_names),
            "ct_wildcards": obs.ct_wildcards[:50], "wildcard_dropped": obs.wildcard_dropped,
            "resolved": obs.resolved, "ct_sample": obs.ct_names[:200] if not obs.resolved else [],
        }, "ct+dns")  # fmt: skip
        for host in obs.hosts[:MAX_HOST_FACTS]:
            out.fact(f"sub:host:{host.name}", "subdomain", {
                "origin": host.origin, "status": host.status, "addresses": host.addresses[:10],
                "cname_chain": host.cname_chain,
            }, "dns", subject=host.name)  # fmt: skip


class TakeoverCheck(SubdomainCheck):
    """Fingerprint matches. CNAME-to-service is the only takeover path GVA reports."""

    SRC = "can-i-take-over-xyz"

    def run(self, obs: SubdomainObservation, out: Emitter) -> None:
        for match in obs.takeovers:
            ref = out.fact(f"sub:takeover:{match.name}", "subdomain_takeover", {
                "service": match.service, "verdict": match.verdict, "evidence": match.evidence,
                "cname_target": match.cname_target, "http_status": match.http_status,
            }, "fingerprint", subject=match.name, raw=bool(match.excerpt))  # fmt: skip
            host = f"sub:host:{match.name}"
            refs = [ref, host] if host in out.facts else [ref]
            if match.verdict == "vulnerable":
                out.finding(
                    "GVA-SUB-TAKEOVER-001",
                    self.SRC,
                    f"Possible subdomain takeover via {match.service}",
                    Severity.HIGH,
                    refs,
                    f"{match.name} is an alias of {match.cname_target} and the service answers like an unclaimed "
                    "resource.",
                    "Remove the DNS record or reclaim the resource at the provider.",
                    0.9,
                    match.name,
                )
            elif match.verdict == "edge_case":
                out.finding(
                    "GVA-SUB-TAKEOVER-002",
                    self.SRC,
                    f"Takeover fingerprint for {match.service} needs manual checking",
                    Severity.LOW,
                    refs,
                    "The upstream project lists this service as an edge case: takeover depends on account state.",
                    "Confirm at the provider whether the resource can be claimed.",
                    0.6,
                    match.name,
                )


class DanglingCnameCheck(SubdomainCheck):
    """An alias whose final target does not exist, without a service fingerprint."""

    def run(self, obs: SubdomainObservation, out: Emitter) -> None:
        matched = {m.name for m in obs.takeovers}
        for host in obs.hosts:
            if host.cname_chain and host.target_status == "nxdomain" and host.name not in matched:
                ref = out.fact(
                    f"sub:host:{host.name}", "subdomain", {"cname_chain": host.cname_chain}, "dns", subject=host.name
                )
                out.finding(
                    "GVA-SUB-DANGLING-001",
                    "RFC 1034",
                    "CNAME points at a name that does not exist",
                    Severity.LOW,
                    [ref],
                    f"{host.name} -> {host.cname_chain[-1]} (NXDOMAIN). No known service fingerprint matches, "
                    "so this is hygiene, not a takeover claim.",
                    "Delete the stale record.",
                    0.9,
                    host.name,
                )


class DanglingNsCheck(SubdomainCheck):
    """Delegations to name servers that cannot serve the zone."""

    def run(self, obs: SubdomainObservation, out: Emitter) -> None:
        for item in obs.dangling_ns:
            ref = out.fact(
                f"sub:ns:{item.name}:{item.ns}",
                "subdomain_delegation",
                {"ns": item.ns, "reason": item.reason},
                "dns",
                subject=item.name,
            )
            severity = Severity.HIGH if item.reason == "nxdomain" else Severity.MEDIUM
            out.finding(
                "GVA-SUB-DANGLING-002",
                "RFC 1034",
                "Delegation to an unclaimed name server",
                severity,
                [ref],
                f"{item.name} is delegated to {item.ns}, which is "
                f"{'missing' if item.reason == 'nxdomain' else 'not authoritative'}.",
                "Remove the NS records or restore the zone.",
                0.8,
                item.name,
            )


class WildcardCheck(SubdomainCheck):
    """Wildcard DNS and out-of-scope answers are reported once, as context."""

    def run(self, obs: SubdomainObservation, out: Emitter) -> None:
        if obs.wildcard_addresses:
            ref = out.fact(
                "sub:wildcard",
                "subdomain_wildcard",
                {"addresses": obs.wildcard_addresses[:10], "dropped": obs.wildcard_dropped},
                "dns",
            )
            out.finding(
                "GVA-SUB-WILDCARD-001",
                "RFC 4592",
                "Wildcard DNS is configured",
                Severity.INFO,
                [ref],
                f"Random names resolve; {obs.wildcard_dropped} guessed names that only matched the wildcard "
                "were dropped.",
            )
        if obs.out_of_scope:
            ref = out.fact(
                "sub:out_of_scope",
                "subdomain_out_of_scope",
                {"count": len(obs.out_of_scope), "names": obs.out_of_scope[:50]},
                "dns",
            )
            out.finding(
                "GVA-SUB-SCOPE-001",
                "scope",
                "Names resolve outside the allowed scope",
                Severity.INFO,
                [ref],
                "These hosts were not contacted. The scope owner may want to review them.",
            )


class SubdomainSuite:
    """Runs every subdomain check and builds the report."""

    def __init__(self, checks: list[SubdomainCheck] | None = None) -> None:
        self.checks = checks or [
            HostFactsCheck(),
            TakeoverCheck(),
            DanglingCnameCheck(),
            DanglingNsCheck(),
            WildcardCheck(),
        ]

    def run(self, obs: SubdomainObservation, tool: str = "subdomains") -> DeterministicReport:
        out = Emitter(tool, obs.domain)
        for check in self.checks:
            check.run(obs, out)
        return DeterministicReport(
            tool=tool, subject=obs.domain, facts=list(out.facts.values()), findings=out.findings,
            warnings=list(obs.warnings), checks_skipped=list(obs.skipped),
            coverage=SubdomainCoverage().build(obs),
        )  # fmt: skip
