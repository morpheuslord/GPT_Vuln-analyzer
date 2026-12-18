import base64
from typing import ClassVar

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype

from gva.core.evidence import Severity
from tests.tools.dns.helpers import build, report, rule_ids


def dnskey(alg=13, seed=b"k"):
    key = base64.b64encode((seed * 64)[:64]).decode()
    return f"257 3 {alg} {key}"


def ds_for(domain, key_text, digest="SHA256"):
    key = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, key_text)
    # The permissive policy lets the fixtures publish SHA-1 DS records, which dnspython refuses to create by default.
    policy = dns.dnssec.allow_all_policy
    return dns.dnssec.make_ds(dns.name.from_text(domain), key, digest, policy=policy).to_text()


class TestDnssec:
    def test_unsigned_is_low(self):
        f = next(x for x in report(build()).findings if x.rule_id == "GVA-DNS-DNSSEC-001")
        assert f.severity == Severity.LOW

    def test_good_chain(self):
        k = dnskey()
        ids = rule_ids(build(records={"DNSKEY": [k], "DS": [ds_for("example.com", k)]}))
        assert not [i for i in ids if "DNSSEC" in i]

    def test_ds_without_dnskey_is_high(self):
        r = report(build(records={"DS": ["1234 13 2 ABCD"]}))
        assert next(x for x in r.findings if x.rule_id == "GVA-DNS-DNSSEC-002").severity == Severity.HIGH

    def test_ds_that_matches_nothing(self):
        k = dnskey()
        other = ds_for("example.com", dnskey(seed=b"z"))
        assert "GVA-DNS-DNSSEC-002" in rule_ids(build(records={"DNSKEY": [k], "DS": [other]}))
        assert "GVA-DNS-DNSSEC-002" in rule_ids(build(records={"DNSKEY": [k], "DS": ["not a ds", "1 2"]}))

    def test_algorithm_policy(self):
        for alg, sev in [(1, Severity.MEDIUM), (3, Severity.MEDIUM), (5, Severity.LOW), (7, Severity.LOW)]:
            r = report(build(records={"DNSKEY": [dnskey(alg)]}))
            assert next(x for x in r.findings if x.rule_id == "GVA-DNS-DNSSEC-003").severity == sev
        for alg in (8, 13, 15):
            assert "GVA-DNS-DNSSEC-003" not in rule_ids(build(records={"DNSKEY": [dnskey(alg)]}))

    def test_nsec3_iterations_and_salt(self):
        base = {"DNSKEY": [dnskey()]}
        assert "GVA-DNS-DNSSEC-004" not in rule_ids(build(records={**base, "NSEC3PARAM": ["1 0 0 -"]}))
        r = report(build(records={**base, "NSEC3PARAM": ["1 0 10 AABB"]}))
        ids = [f.rule_id for f in r.findings]
        assert "GVA-DNS-DNSSEC-004" in ids and "GVA-DNS-DNSSEC-005" in ids
        big = report(build(records={**base, "NSEC3PARAM": ["1 0 500 -"]}))
        assert next(x for x in big.findings if x.rule_id == "GVA-DNS-DNSSEC-004").severity == Severity.MEDIUM

    def test_sha1_only_ds(self):
        k = dnskey()
        ids = rule_ids(build(records={"DNSKEY": [k], "DS": [ds_for("example.com", k, "SHA1")]}))
        assert "GVA-DNS-DNSSEC-006" in ids
        assert "GVA-DNS-DNSSEC-002" not in ids  # a SHA-1 DS that matches its key is weak, not broken

    def test_failed_queries_warn_instead_of_claiming_unsigned(self):
        r = report(build(statuses={"DNSKEY": "timeout"}))
        assert "GVA-DNS-DNSSEC-001" not in [f.rule_id for f in r.findings] and r.warnings

    def test_garbage_records_never_crash(self):
        report(
            build(
                records={
                    "DNSKEY": ["", "x", "257 3 13", "a b c d"],
                    "DS": ["", "q", "1 2 3"],
                    "NSEC3PARAM": ["", "x y z"],
                }
            )
        )


class TestZoneTransfer:
    def test_allowed_is_high_and_count_comes_from_code(self):
        r = report(
            build(
                axfr_attempted=True,
                axfr=[
                    {
                        "ns": "ns1.example.com",
                        "ip": "192.0.2.1",
                        "status": "allowed",
                        "record_count": 42,
                        "truncated": False,
                    },
                    {
                        "ns": "ns2.example.com",
                        "ip": "192.0.2.2",
                        "status": "refused",
                        "record_count": 0,
                        "truncated": False,
                    },
                ],
            )
        )
        hits = [f for f in r.findings if f.rule_id == "GVA-DNS-AXFR-001"]
        assert len(hits) == 1 and hits[0].severity == Severity.HIGH and "42" in hits[0].description
        assert len([f for f in r.facts if f.kind == "dns_axfr"]) == 2

    def test_refused_timeout_and_error_are_not_findings(self):
        r = report(
            build(
                axfr_attempted=True,
                axfr=[{"ns": "n", "ip": "1.1.1.1", "status": s} for s in ("refused", "timeout", "error")],
            )
        )
        assert not [f for f in r.findings if "AXFR" in f.rule_id]

    def test_not_attempted_is_skipped(self):
        assert "zone_transfer" in report(build()).checks_skipped


class TestDelegation:
    def test_lame_and_unresolvable(self):
        obs = build(
            records={"NS": ["ns1.example.com", "ns2.example.com"]},
            ns_addresses={"ns1.example.com": ["192.0.2.1"], "ns2.example.com": []},
            ns_authoritative={"ns1.example.com": True},
        )
        assert "GVA-DNS-DELEG-001" in rule_ids(obs)
        lame = build(
            records={"NS": ["ns1.example.com"]},
            ns_addresses={"ns1.example.com": ["192.0.2.1"]},
            ns_authoritative={"ns1.example.com": False},
        )
        assert "GVA-DNS-DELEG-001" in rule_ids(lame)

    def test_healthy_diverse_set(self):
        obs = build(
            records={"NS": ["a.example.com", "b.example.com"]},
            ns_addresses={"a.example.com": ["192.0.2.1"], "b.example.com": ["198.51.100.1"]},
            ns_authoritative={"a.example.com": True, "b.example.com": True},
        )
        assert not [i for i in rule_ids(obs) if "DELEG" in i]

    def test_single_ns_and_same_slash24(self):
        assert "GVA-DNS-DELEG-002" in rule_ids(
            build(
                records={"NS": ["a.example.com"]},
                ns_addresses={"a.example.com": ["192.0.2.1"]},
                ns_authoritative={"a.example.com": True},
            )
        )
        same = build(
            records={"NS": ["a.example.com", "b.example.com"]},
            ns_addresses={"a.example.com": ["192.0.2.1"], "b.example.com": ["192.0.2.9"]},
            ns_authoritative={"a.example.com": True, "b.example.com": True},
        )
        assert "GVA-DNS-DELEG-002" in rule_ids(same)

    def test_ns_cname_and_ipv6_only(self):
        obs = build(
            records={"NS": ["a.example.com"]},
            ns_addresses={"a.example.com": ["2001:db8::1"]},
            ns_authoritative={"a.example.com": True},
            ns_cname=["a.example.com"],
        )
        assert "GVA-DNS-DELEG-003" in rule_ids(obs)

    def test_no_ns_no_findings(self):
        assert not [i for i in rule_ids(build()) if "DELEG" in i]


class TestCaa:
    def test_absent_is_info_present_is_clean(self):
        r = report(build())
        assert next(x for x in r.findings if x.rule_id == "GVA-DNS-CAA-001").severity == Severity.INFO
        assert "GVA-DNS-CAA-001" not in rule_ids(build(records={"CAA": ['0 issue "letsencrypt.org"']}))

    def test_failed_query_is_silent(self):
        assert "GVA-DNS-CAA-001" not in rule_ids(build(statuses={"CAA": "timeout"}))


class TestSpfCheck:
    def txt(self, spf, **extra):
        return build(records={"TXT": [spf]}, spf={"txt": {"example.com": [spf], **extra}, "hosts": {}})

    def test_missing(self):
        assert "GVA-DNS-SPF-001" in rule_ids(build(spf={"txt": {"example.com": []}}))

    def test_plus_all_is_high_and_tilde_low(self):
        r = report(self.txt("v=spf1 +all"))
        assert next(x for x in r.findings if x.rule_id == "GVA-DNS-SPF-005").severity == Severity.HIGH
        assert "GVA-DNS-SPF-007" in rule_ids(self.txt("v=spf1 ~all"))
        assert "GVA-DNS-SPF-006" in rule_ids(self.txt("v=spf1 ?all"))
        assert not [i for i in rule_ids(self.txt("v=spf1 -all")) if "SPF" in i]

    def test_lookup_limit_reported_with_exact_count(self):
        incs = " ".join(f"include:i{n}.x" for n in range(11))
        txt = {f"i{n}.x": ["v=spf1 -all"] for n in range(11)}
        r = report(self.txt(f"v=spf1 {incs} -all", **txt))
        f = next(x for x in r.findings if x.rule_id == "GVA-DNS-SPF-003")
        assert "11" in f.description
        assert next(x for x in r.facts if x.fact_id == "dns:spf").value["lookups"] == 11

    def test_multiple_records_stops_further_grading(self):
        obs = build(
            records={"TXT": ["v=spf1 -all", "v=spf1 +all"]},
            spf={"txt": {"example.com": ["v=spf1 -all", "v=spf1 +all"]}},
        )
        ids = rule_ids(obs)
        assert "GVA-DNS-SPF-002" in ids and "GVA-DNS-SPF-005" not in ids

    def test_ptr_and_wide_ranges_and_no_all(self):
        ids = rule_ids(self.txt("v=spf1 ptr ip4:10.0.0.0/8"))
        assert {"GVA-DNS-SPF-008", "GVA-DNS-SPF-009", "GVA-DNS-SPF-012"} <= set(ids)

    def test_txt_failure_is_not_reported_as_missing(self):
        r = report(build(statuses={"TXT": "timeout"}, spf={"txt": {"example.com": None}}))
        assert "GVA-DNS-SPF-001" not in [f.rule_id for f in r.findings] and r.warnings

    def test_report_is_valid_and_facts_cited(self):
        r = report(self.txt("v=spf1 +all"))
        assert all(ref in {f.fact_id for f in r.facts} for f in r.findings for ref in f.fact_refs)


class TestNonexistentDomain:
    """A domain that answers NXDOMAIN at the apex has no records to judge, so no "missing record" findings."""

    NX: ClassVar[dict[str, str]] = {
        "A": "nxdomain",
        "NS": "nxdomain",
        "SOA": "nxdomain",
        "TXT": "nxdomain",
        "CAA": "nxdomain",
    }

    def test_nxdomain_apex_reports_no_findings(self):
        out = report(build("gone.example", statuses=dict(self.NX)))
        assert out.findings == []
        assert "record_checks_nxdomain" in out.checks_skipped
        assert any(fact.kind == "dns_records" for fact in out.facts)

    def test_existing_domain_still_checked(self):
        statuses = dict(self.NX, A="ok")
        assert "GVA-DNS-SPF-001" in rule_ids(build("live.example", records={"A": ["192.0.2.1"]}, statuses=statuses))
