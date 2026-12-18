"""What a dns run covered: names and record types asked, answers, resolvers, failures, mail and DNSSEC checks."""

from __future__ import annotations

from gva.core.evidence import Coverage, CoverageItem
from gva.tools.dns.observation import RECORD_TYPES, DnsObservation
from gva.tools.net_coverage import counts, item, listing, plural, sample_line

FAILURES = (("timeout", "timeouts"), ("servfail", "SERVFAIL"), ("refused", "refused"), ("error", "other errors"))
FAILED = {"timeout", "servfail", "refused", "error"}
SAMPLE_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CAA")


class DnsCoverage:
    """Builds the coverage record from a ``DnsObservation``. Pure."""

    def build(self, obs: DnsObservation) -> Coverage:
        asked = [t for t in RECORD_TYPES if t in obs.statuses] or [t for t in RECORD_TYPES if t in obs.records]
        answers = [(t, len(obs.of(t))) for t in asked]
        answered = [f"{t} {n:,}" for t, n in answers if n]
        empty_types = [t for t, n in answers if not n]
        total_answers = sum(n for _t, n in answers)
        names = obs.names_queried or [obs.domain]
        statuses = obs.answer_statuses or self._statuses_from_records(obs, asked)
        queries = obs.queries or len(asked)

        items: list[CoverageItem] = [
            item("names queried", f"{len(names):,} ({listing((sample_line(n, 80) for n in names), limit=4)})"),
            item("queries sent", f"{queries:,}"),
            item("record types asked", listing(asked, limit=len(RECORD_TYPES))),
            item("answers per type", (", ".join(answered) or "none") + self._empty(empty_types)),
            item("resolvers used", listing(obs.resolvers) if obs.resolvers else "system default resolver"),
            item("NXDOMAIN answers", f"{statuses.get('nxdomain', 0):,} (names that do not exist)"),
            item("failures", counts(((word, statuses.get(status, 0)) for status, word in FAILURES), empty="none")),
            item("name servers", self._name_servers(obs)),
            item("DNSSEC", self._dnssec(obs)),
            item("SPF", self._spf(obs)),
            item("DMARC", self._dmarc(obs)),
            item("DKIM", self._dkim(obs)),
            item("MTA-STS", self._mta_sts(obs)),
            item("zone transfer", self._axfr(obs)),
        ]
        if obs.ptr:
            items.append(item("reverse lookups", plural(len(obs.ptr), "address", "addresses") + " answered"))

        empty_reason = None
        if obs.status_of("A") == "nxdomain" and obs.status_of("NS") == "nxdomain":
            empty_reason = f"{obs.domain} does not exist (NXDOMAIN), so there were no records to check."
        elif asked and all(obs.status_of(t) in FAILED for t in asked):
            empty_reason = f"Every record query for {obs.domain} failed (timeouts or server errors)."
        elif asked and not total_answers:
            empty_reason = f"No DNS records were returned for {obs.domain}."
        summary = (
            f"Asked {plural(queries, 'DNS question')} about {plural(len(names), 'name')} for {obs.domain}: "
            f"{plural(total_answers, 'record')} across {plural(len(answered), 'record type')}"
        )
        return Coverage(summary=summary + ".", items=items, sample=self._sample(obs), empty_reason=empty_reason)

    @staticmethod
    def _statuses_from_records(obs: DnsObservation, asked: list[str]) -> dict[str, int]:
        tally: dict[str, int] = {}
        for rtype in asked:
            status = obs.status_of(rtype)
            tally[status] = tally.get(status, 0) + 1
        return tally

    @staticmethod
    def _empty(types: list[str]) -> str:
        return f"; no answer for {', '.join(types)}" if types else ""

    @staticmethod
    def _name_servers(obs: DnsObservation) -> str:
        listed = obs.of("NS")
        if not listed:
            return "none listed"
        contacted = sum(1 for ips in obs.ns_addresses.values() if ips)
        authoritative = sum(1 for verdict in obs.ns_authoritative.values() if verdict)
        return (
            f"{len(listed):,} listed, {len(obs.ns_resolved):,} resolved, {contacted:,} asked directly, "
            f"{authoritative:,} answered as authoritative"
        )

    @staticmethod
    def _dnssec(obs: DnsObservation) -> str:
        if obs.status_of("DNSKEY") in FAILED or obs.status_of("DS") in FAILED:
            return "not evaluated (the DNSKEY or DS query failed)"
        keys, ds = len(obs.of("DNSKEY")), len(obs.of("DS"))
        state = "signed" if keys else "not signed"
        return f"checked: {plural(keys, 'DNSKEY')}, {plural(ds, 'DS record')} ({state})"

    @staticmethod
    def _spf(obs: DnsObservation) -> str:
        if obs.status_of("TXT") in FAILED:
            return "not evaluated (the TXT query failed)"
        found = any(t.lower().startswith("v=spf1") for t in obs.of("TXT"))
        txt = obs.spf.get("txt") if isinstance(obs.spf, dict) else None
        followed = max(len(txt) - 1, 0) if isinstance(txt, dict) else 0
        if not found:
            return "checked, no SPF record"
        return f"checked, record found, {plural(followed, 'include')} followed"

    @staticmethod
    def _dmarc(obs: DnsObservation) -> str:
        if obs.dmarc_status != "ok":
            return f"not evaluated (the query failed: {obs.dmarc_status})"
        found = any(r.lower().replace(" ", "").startswith("v=dmarc1") for r in obs.dmarc_records)
        return "checked, record found" if found else "checked, no DMARC record"

    @staticmethod
    def _dkim(obs: DnsObservation) -> str:
        if not obs.dkim_probed:
            return "not probed"
        return f"{plural(len(obs.dkim_probed), 'selector')} probed, {len(obs.dkim):,} with a key"

    @staticmethod
    def _mta_sts(obs: DnsObservation) -> str:
        if not obs.mta_sts_checked:
            return "not checked"
        if not obs.mta_sts_txt:
            return "checked, no MTA-STS record"
        policy = obs.mta_sts_policy
        if policy is None:
            return "checked, record found"
        if policy.skipped:
            return "checked, record found, policy not fetched (outside the scope)"
        if policy.error:
            return "checked, record found, policy fetch failed"
        return f"checked, record found, policy fetched (HTTP {policy.status})"

    @staticmethod
    def _axfr(obs: DnsObservation) -> str:
        if not obs.axfr_attempted:
            return "not tried"
        if not obs.axfr:
            return "no name server address could be asked"
        allowed = sum(1 for a in obs.axfr if a.get("status") == "allowed")
        return f"tried on {plural(len(obs.axfr), 'address', 'addresses')}, {allowed:,} allowed it"

    @staticmethod
    def _sample(obs: DnsObservation) -> list[str]:
        lines: list[str] = []
        for rtype in SAMPLE_TYPES:
            for record in obs.of(rtype)[:1]:
                lines.append(sample_line(f"{obs.domain} {rtype} {record}", 120))
        return lines[:5]
