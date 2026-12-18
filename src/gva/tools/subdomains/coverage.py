"""What a subdomain run covered: sources asked, names found and resolved, takeover probes."""

from __future__ import annotations

from gva.core.evidence import Coverage, CoverageItem
from gva.tools.net_coverage import counts, item, plural, sample_line
from gva.tools.subdomains.observation import SubdomainObservation

# Collector source names -> how a person would say them.
SOURCES = {
    "certificate transparency": "certificate transparency (crt.sh)",
    "wordlist": "wordlist",
    "permutations": "permutations of CT names",
    "suggested labels": "suggested labels",
}
RESOLUTION_WORDS = (
    ("resolved", "resolved"),
    ("nxdomain", "NXDOMAIN"),
    ("noanswer", "no answer"),
    ("failed", "failed"),
    ("out_of_scope", "out of scope"),
)


class SubdomainCoverage:
    """Builds the coverage record from a ``SubdomainObservation``. Pure."""

    def build(self, obs: SubdomainObservation) -> Coverage:
        offered = obs.source_counts.items()
        sources = [f"{SOURCES.get(name, name)} {n:,}" for name, n in offered if n or name != "suggested labels"]
        resolved_total = sum(obs.resolve_counts.values())
        items: list[CoverageItem] = [
            item("sources used", ", ".join(sources) or self._sources_from_skips(obs)),
            item("candidate names", f"{obs.candidate_count:,}"),
            item("names in CT logs", f"{len(obs.ct_names):,}" + self._wildcards(obs)),
        ]
        if obs.resolved:
            items += [
                item(
                    "names resolved",
                    f"{resolved_total or obs.candidate_count:,} looked up: "
                    + counts(((word, obs.resolve_counts.get(key, 0)) for key, word in RESOLUTION_WORDS), "no answers"),
                ),
                item("hosts confirmed", self._confirmed(obs)),
                item("wildcard DNS", self._wildcard(obs)),
                item("takeover probes", self._takeover(obs)),
                item("dangling delegations", f"{len(obs.dangling_ns):,}"),
            ]
        else:
            items.append(item("names resolved", "none (resolution was turned off)"))

        empty_reason = None
        if not obs.candidate_count:
            empty_reason = f"No candidate names were found for {obs.domain}, so nothing was resolved."
        elif obs.resolved and not obs.hosts:
            empty_reason = f"None of the {plural(obs.candidate_count, 'candidate name')} resolved inside the scope."
        summary = f"Gathered {plural(obs.candidate_count, 'candidate name')} for {obs.domain}"
        if obs.resolved:
            summary += (
                f", resolved them and confirmed {plural(len(obs.hosts), 'host')}; "
                f"{plural(obs.takeover_checked, 'host')} checked for takeover"
            )
        else:
            summary += " without resolving them"
        sample = [self._host_line(h.name, h.addresses, h.cname_chain) for h in obs.hosts[:5]]
        return Coverage(summary=summary + ".", items=items, sample=sample, empty_reason=empty_reason)

    @staticmethod
    def _confirmed(obs: SubdomainObservation) -> str:
        aliases = sum(1 for h in obs.hosts if h.cname_chain)
        return f"{len(obs.hosts):,} ({aliases:,} through a CNAME)" if aliases else f"{len(obs.hosts):,}"

    @staticmethod
    def _sources_from_skips(obs: SubdomainObservation) -> str:
        return "none recorded" if "certificate_transparency" not in obs.skipped else "certificate transparency skipped"

    @staticmethod
    def _wildcards(obs: SubdomainObservation) -> str:
        return f" (plus {plural(len(obs.ct_wildcards), 'wildcard name')})" if obs.ct_wildcards else ""

    @staticmethod
    def _wildcard(obs: SubdomainObservation) -> str:
        if not obs.wildcard_addresses:
            return "not detected"
        return f"detected, {plural(obs.wildcard_dropped, 'guess', 'guesses')} dropped as wildcard answers"

    @staticmethod
    def _takeover(obs: SubdomainObservation) -> str:
        if "takeover" in obs.skipped:
            return "not run"
        matched = sum(1 for m in obs.takeovers if m.verdict == "vulnerable")
        return (
            f"{plural(obs.takeover_checked, 'host')} checked, {obs.takeover_probed:,} fetched over HTTP, "
            f"{obs.takeover_unreachable:,} unreachable, {matched:,} matched a vulnerable fingerprint"
        )

    @staticmethod
    def _host_line(name: str, addresses: list[str], chain: list[str]) -> str:
        target = f"CNAME {chain[-1]}" if chain else " ".join(addresses[:2])
        return sample_line(f"{name} {target}".strip(), 120)
