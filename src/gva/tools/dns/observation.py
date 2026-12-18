"""What the dns collector saw, as one plain data model.

It is stored in ``RawObservation.data`` as a dict, so ``analyse`` stays pure: every check
reads this model and nothing else.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "DNSKEY", "DS", "NSEC3PARAM")


class MtaStsPolicy(BaseModel):
    """The policy file fetched from ``mta-sts.<domain>``. ``error`` is set when it could not be read."""

    status: int | None = None
    content_type: str | None = None
    text: str | None = None
    error: str | None = None
    # Set (with the reason) when the policy was deliberately not fetched, e.g. the host is out of scope.
    skipped: str | None = None


class DnsObservation(BaseModel):
    """Everything the checks need, keyed by plain names so tests can build it by hand."""

    domain: str
    records: dict[str, list[str]] = Field(default_factory=dict)
    statuses: dict[str, str] = Field(default_factory=dict)
    # Every address each NS name resolved to, and the subset that was in scope and contacted.
    ns_resolved: dict[str, list[str]] = Field(default_factory=dict)
    ns_addresses: dict[str, list[str]] = Field(default_factory=dict)
    ns_out_of_scope: list[str] = Field(default_factory=list)
    ns_authoritative: dict[str, bool | None] = Field(default_factory=dict)
    ns_cname: list[str] = Field(default_factory=list)
    ptr: dict[str, list[str]] = Field(default_factory=dict)
    spf: dict[str, Any] = Field(default_factory=dict)
    dmarc_records: list[str] = Field(default_factory=list)
    dmarc_status: str = "ok"
    # Report domain -> authorised? ``None`` means the lookup failed, so nothing is claimed.
    dmarc_external: dict[str, bool | None] = Field(default_factory=dict)
    dkim_probed: list[str] = Field(default_factory=list)
    dkim: dict[str, list[str]] = Field(default_factory=dict)
    mta_sts_checked: bool = False
    mta_sts_txt: list[str] = Field(default_factory=list)
    mta_sts_policy: MtaStsPolicy | None = None
    axfr_attempted: bool = False
    axfr: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    # What was asked, for the coverage record: resolvers used, how many questions went out,
    # how each answered (status -> count) and the distinct names asked about (capped).
    resolvers: list[str] = Field(default_factory=list)
    queries: int = 0
    answer_statuses: dict[str, int] = Field(default_factory=dict)
    names_queried: list[str] = Field(default_factory=list)

    def of(self, rtype: str) -> list[str]:
        return self.records.get(rtype, [])

    def status_of(self, rtype: str) -> str:
        return self.statuses.get(rtype, "ok" if self.of(rtype) else "noanswer")

    def nonexistent(self) -> bool:
        """True when the apex answered NXDOMAIN for A, NS and SOA alike: the domain does not exist.

        A missing SPF, DMARC, CAA or DNSSEC record on a name that does not exist is not a finding.
        """
        return all(self.statuses.get(rtype) == "nxdomain" for rtype in ("A", "NS", "SOA"))

    def untrusted(self) -> dict[str, str]:
        """Raw attacker-controlled text, keyed by the id of the fact that carries it."""
        spans: dict[str, str] = {}
        spf = [t for t in self.of("TXT") if t.lower().startswith("v=spf1")]
        if spf:
            spans["dns:spf"] = "\n".join(spf)
        if self.dmarc_records:
            spans["dns:dmarc"] = "\n".join(self.dmarc_records)
        for selector, texts in self.dkim.items():
            spans[f"dns:dkim:{selector}"] = "\n".join(texts)
        if self.mta_sts_txt:
            spans["dns:mtasts"] = "\n".join(self.mta_sts_txt)
        if self.mta_sts_policy and self.mta_sts_policy.text:
            spans["dns:mtasts:policy"] = self.mta_sts_policy.text
        others = [t for t in self.of("TXT") if not t.lower().startswith("v=spf1")]
        if others:
            spans["dns:txt"] = "\n".join(others)
        return spans
