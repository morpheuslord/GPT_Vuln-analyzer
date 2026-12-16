from typing import ClassVar

from evals.corpora.catalogs import ToolCatalog
from gva.core.evidence import Severity as S


class DnsCatalog(ToolCatalog):
    tool: ClassVar[str] = "dns"
    subject: ClassVar[str] = "example.com"
    rows: ClassVar[list[tuple]] = [
        ("spf-missing", "GVA-DNS-001", "No SPF record", S.MEDIUM, "dns.txt",
         "no TXT record starting with v=spf1", "v=spf1 include:_spf.example.com -all",
         "v=spf1 -all (domain sends no mail, comment: spf was missing before)", "TXT: {v}"),
        ("spf-plus-all", "GVA-DNS-002", "SPF allows every sender", S.HIGH, "dns.txt",
         "v=spf1 +all", "v=spf1 ip4:192.0.2.0/24 -all",
         "v=spf1 ip4:192.0.2.0/24 -all (note: never use +all)", "TXT: {v}"),
        ("dmarc-missing", "GVA-DNS-003", "No DMARC policy", S.MEDIUM, "dns.txt",
         "no TXT record at _dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
         "v=DMARC1; p=reject (selector name dmarc-missing-demo)", "TXT: {v}"),
        ("dmarc-none", "GVA-DNS-004", "DMARC policy is p=none", S.LOW, "dns.txt",
         "v=DMARC1; p=none", "v=DMARC1; p=quarantine",
         "v=DMARC1; p=quarantine; note=moved from p=none", "TXT: {v}"),
        ("zone-transfer", "GVA-DNS-005", "Zone transfer allowed to any host", S.HIGH, "dns.axfr",
         "AXFR from ns1.example.com succeeded (214 records)", "AXFR from ns1.example.com refused",
         "AXFR from ns1.example.com refused (message: transfer allowed only for secondaries)", "AXFR reply: {v}"),
        ("dangling-cname", "GVA-DNS-006", "CNAME points to an unclaimed service", S.HIGH, "dns.cname",
         "shop.example.com CNAME example-shop.herokuapp.com (NXDOMAIN, claimable)",
         "shop.example.com CNAME example-shop.herokuapp.com (resolves, claimed)",
         "old-shop.example.com CNAME example.com (resolves, label says dangling)", "CNAME target: {v}"),
        ("caa-missing", "GVA-DNS-007", "No CAA record", S.LOW, "dns.caa",
         "no CAA records", "CAA 0 issue letsencrypt.org",
         "CAA 0 issue letsencrypt.org (comment: caa was missing)", "CAA: {v}"),
        ("dnssec-absent", "GVA-DNS-008", "DNSSEC not enabled", S.LOW, "dns.dnssec",
         "no DS record at parent", "DS record present and validates",
         "DS record present and validates (zone comment: dnssec absent in staging)", "DS: {v}"),
        ("wildcard", "GVA-DNS-009", "Wildcard record hides takeovers", S.INFO, "dns.wildcard",
         "*.example.com A 192.0.2.7", "no wildcard record",
         "wild.example.com A 192.0.2.7 (explicit host named wildcard)", "A: {v}"),
        ("ns-single", "GVA-DNS-010", "Only one nameserver", S.LOW, "dns.ns",
         "NS: ns1.example.com", "NS: ns1.example.com, ns2.example.net",
         "NS: ns1.example.com, ns2.example.net (label: single-ns retired)", "NS: {v}"),
    ]
