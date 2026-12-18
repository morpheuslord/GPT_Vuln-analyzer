"""DNSSEC checks: DS to DNSKEY match, algorithm policy (RFC 8624) and NSEC3 parameters (RFC 9276).

The chain check is structural: a DS record must match a DNSKEY of the zone by key tag,
algorithm and digest. It does not walk signatures up to the root.
"""

from __future__ import annotations

from typing import Any

import dns.dnssec
import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from dns.rdtypes.ANY.DNSKEY import DNSKEY

from gva.core.evidence import Severity
from gva.tools.dns.checks import Check, Emitter
from gva.tools.dns.observation import DnsObservation

# RFC 8624 section 3.1: MUST NOT sign with these.
FORBIDDEN_ALGORITHMS = {1: "RSAMD5", 3: "DSA", 6: "DSA-NSEC3-SHA1", 12: "ECC-GOST"}
# NOT RECOMMENDED.
DISCOURAGED_ALGORITHMS = {5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1"}
_DIGESTS = {1: "SHA1", 2: "SHA256", 4: "SHA384"}


class DnssecCheck(Check):
    """Signed or not, chain intact or not, and whether the parameters follow current guidance."""

    SRC = "RFC 4035"

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        failed = {"timeout", "servfail", "refused", "error"}
        if obs.status_of("DNSKEY") in failed or obs.status_of("DS") in failed:
            obs.warnings.append("DNSSEC queries failed, DNSSEC not evaluated")
            return
        keys, ds_records = obs.of("DNSKEY"), obs.of("DS")
        algorithms = sorted({self._int(k.split()[2]) for k in keys if len(k.split()) >= 4} - {None})  # type: ignore[type-var]
        nsec3 = [self._nsec3(r) for r in obs.of("NSEC3PARAM")]
        value: dict[str, Any] = {
            "dnskey_count": len(keys), "ds_count": len(ds_records), "algorithms": algorithms,
            "nsec3": [n for n in nsec3 if n],
        }  # fmt: skip
        ref = out.fact("dns:dnssec", "dns_dnssec", value, "dns")
        if not keys and not ds_records:
            out.finding(
                "GVA-DNS-DNSSEC-001",
                self.SRC,
                "Domain is not DNSSEC signed",
                Severity.LOW,
                [ref],
                remediation="Sign the zone and publish a DS record at the registrar.",
            )
            return
        if ds_records and not keys:
            out.finding(
                "GVA-DNS-DNSSEC-002",
                self.SRC,
                "DS record published but zone has no DNSKEY",
                Severity.HIGH,
                [ref],
                "Validating resolvers will treat the domain as bogus and fail to resolve it.",
                confidence=0.95,
            )
        elif ds_records and keys and not self._chain_matches(obs.domain, keys, ds_records):
            out.finding(
                "GVA-DNS-DNSSEC-002",
                self.SRC,
                "No DS record matches a zone DNSKEY",
                Severity.HIGH,
                [ref],
                "Key tag, algorithm or digest of every DS differs from the zone keys, so the chain of trust is broken.",
                confidence=0.95,
            )
        for alg in algorithms:
            if alg in FORBIDDEN_ALGORITHMS:
                out.finding(
                    "GVA-DNS-DNSSEC-003",
                    "RFC 8624",
                    f"Forbidden DNSSEC algorithm {FORBIDDEN_ALGORITHMS[alg]}",
                    Severity.MEDIUM,
                    [ref],
                )
            elif alg in DISCOURAGED_ALGORITHMS:
                out.finding(
                    "GVA-DNS-DNSSEC-003",
                    "RFC 8624",
                    f"Discouraged DNSSEC algorithm {DISCOURAGED_ALGORITHMS[alg]}",
                    Severity.LOW,
                    [ref],
                )
        for item in (n for n in nsec3 if n):
            if item["iterations"] > 0:
                severity = Severity.MEDIUM if item["iterations"] > 100 else Severity.LOW
                out.finding(
                    "GVA-DNS-DNSSEC-004",
                    "RFC 9276",
                    f"NSEC3 uses {item['iterations']} extra iterations",
                    severity,
                    [ref],
                    "RFC 9276 says iterations must be 0; extra work only helps attackers exhaust resolvers.",
                )
            if item["salt"]:
                out.finding(
                    "GVA-DNS-DNSSEC-005",
                    "RFC 9276",
                    "NSEC3 uses a salt",
                    Severity.INFO,
                    [ref],
                    "RFC 9276 recommends an empty salt.",
                )
        digests = {self._int(d.split()[2]) for d in ds_records if len(d.split()) >= 4}
        if digests == {1}:
            out.finding(
                "GVA-DNS-DNSSEC-006",
                "RFC 8624",
                "DS uses only a SHA-1 digest",
                Severity.LOW,
                [ref],
                remediation="Publish a SHA-256 DS as well.",
            )

    @staticmethod
    def _int(text: str) -> int | None:
        return int(text) if text.isascii() and text.isdigit() and len(text) <= 6 else None

    @staticmethod
    def _nsec3(text: str) -> dict[str, Any] | None:
        parts = text.split()
        if len(parts) < 4 or not (parts[2].isascii() and parts[2].isdigit() and len(parts[2]) <= 6):
            return None
        return {"iterations": int(parts[2]), "salt": parts[3] != "-"}

    @staticmethod
    def _chain_matches(domain: str, keys: list[str], ds_records: list[str]) -> bool:
        origin = dns.name.from_text(domain)
        parsed_keys: list[DNSKEY] = []
        for text in keys:
            try:
                key = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, text)
            except (dns.exception.DNSException, ValueError):
                continue
            if isinstance(key, DNSKEY):  # always true for a DNSKEY parse; it tells the type checker as much
                parsed_keys.append(key)
        for text in ds_records:
            parts = text.split()
            if len(parts) < 4 or not all(p.isascii() and p.isdigit() and len(p) <= 6 for p in parts[:3]):
                continue
            tag, alg, digest_type = (int(p) for p in parts[:3])
            wanted = "".join(parts[3:]).lower()
            for key in parsed_keys:
                if dns.dnssec.key_id(key) != tag or int(key.algorithm) != alg:
                    continue
                if digest_type not in _DIGESTS:
                    return True  # same tag and algorithm, digest type we cannot compute: give the benefit of the doubt
                try:
                    # Recomputing a published DS to compare is validation. In creating mode dnspython's default
                    # policy refuses SHA-1, which would make every SHA-1 DS look broken.
                    made = dns.dnssec.make_ds(origin, key, _DIGESTS[digest_type], validating=True)
                except (dns.exception.DNSException, ValueError, TypeError):
                    continue
                if made.digest.hex().lower() == wanted:
                    return True
        return False
