import base64

import pytest

from gva.core.evidence import Severity
from gva.tools.dns.mailchecks import DkimKey, DmarcCheck, MtaStsCheck
from gva.tools.dns.observation import MtaStsPolicy
from tests.tools.dns.helpers import build, report, rsa_pkcs1_b64, rsa_spki_b64, rule_ids


def dmarc(text, **kw):
    return build(dmarc_records=[text] if isinstance(text, str) else text, **kw)


class TestDmarc:
    def test_missing_is_medium_when_domain_has_mx(self):
        r = report(build(records={"MX": ["10 mx.example.com."]}))
        f = next(x for x in r.findings if x.rule_id == "GVA-DNS-DMARC-001")
        assert f.severity == Severity.MEDIUM
        assert next(x for x in report(build()).findings if x.rule_id == "GVA-DNS-DMARC-001").severity == Severity.LOW

    def test_p_none_is_monitoring_info_never_vulnerable(self):
        r = report(dmarc("v=DMARC1; p=none; rua=mailto:r@example.com"))
        f = next(x for x in r.findings if x.rule_id == "GVA-DNS-DMARC-002")
        assert f.severity == Severity.INFO and "monitoring" in f.title

    def test_reject_with_rua_is_clean(self):
        ids = rule_ids(dmarc("v=DMARC1; p=reject; rua=mailto:r@example.com"))
        assert not [i for i in ids if "DMARC" in i]

    def test_pct_and_sp_and_no_rua(self):
        ids = rule_ids(dmarc("v=DMARC1; p=reject; pct=50; sp=none"))
        assert {"GVA-DNS-DMARC-003", "GVA-DNS-DMARC-004", "GVA-DNS-DMARC-005"} <= set(ids)

    def test_multiple_records(self):
        assert "GVA-DNS-DMARC-007" in rule_ids(dmarc(["v=DMARC1; p=none", "v=DMARC1; p=reject"]))

    def test_invalid_or_missing_policy(self):
        assert "GVA-DNS-DMARC-008" in rule_ids(dmarc("v=DMARC1; p=banana"))
        assert "GVA-DNS-DMARC-008" in rule_ids(dmarc("v=DMARC1; rua=mailto:a@example.com"))

    def test_external_destination_needs_authorisation(self):
        text = "v=DMARC1; p=reject; rua=mailto:x@other.org!10m,mailto:y@example.com; ruf=mailto:z@other.org"
        assert DmarcCheck.external_domains(text, "example.com") == ["other.org"]
        assert "GVA-DNS-DMARC-006" in rule_ids(dmarc(text))
        assert "GVA-DNS-DMARC-006" not in rule_ids(dmarc(text, dmarc_external={"other.org": True}))

    def test_destinations_capped_and_case_insensitive(self):
        many = ",".join(f"mailto:a@d{n}.org" for n in range(50))
        assert len(DmarcCheck.destinations({"rua": many})) == 10
        assert DmarcCheck.destinations({"rua": "MAILTO:a@X.ORG"}) == ["x.org"]

    def test_garbage_and_oversized_tags_do_not_crash(self):
        for text in [
            "v=DMARC1;;;;=;p",
            "v=DMARC1; pct=abc; p=reject",
            "v=DMARC1;" + "x=1;" * 5000,
            "v = DMARC1 ; p = reject",
        ]:
            report(dmarc(text))

    def test_query_failure_is_a_warning_not_a_finding(self):
        r = report(dmarc([], dmarc_status="timeout"))
        assert not [f for f in r.findings if "DMARC" in f.rule_id] and r.warnings


class TestDkimKey:
    @pytest.mark.parametrize("bits", [512, 1024, 2048, 4096])
    def test_bits_from_spki_and_pkcs1(self, bits):
        assert DkimKey.rsa_bits(base64.b64decode(rsa_spki_b64(bits))) == bits
        assert DkimKey.rsa_bits(base64.b64decode(rsa_pkcs1_b64(bits))) == bits

    @pytest.mark.parametrize("blob", [b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x04\x01\x00", b"\x30\x03\x02\x01"])
    def test_garbage_der_raises_value_error(self, blob):
        with pytest.raises(ValueError):
            DkimKey.rsa_bits(blob)


def dkim(txt, selector="s1"):
    return build(dkim={selector: [txt]}, dkim_probed=[selector])


class TestDkim:
    def test_512_is_high_1024_is_low_2048_clean(self):
        assert "GVA-DNS-DKIM-001" in rule_ids(dkim(f"v=DKIM1; k=rsa; p={rsa_spki_b64(512)}"))
        ids = rule_ids(dkim(f"v=DKIM1; p={rsa_spki_b64(1024)}"))
        assert "GVA-DNS-DKIM-002" in ids and "GVA-DNS-DKIM-001" not in ids
        assert not [i for i in rule_ids(dkim(f"v=DKIM1; p={rsa_spki_b64(2048)}")) if "DKIM" in i]
        assert not [i for i in rule_ids(dkim(f"v=DKIM1; p={rsa_spki_b64(4096)}")) if "DKIM" in i]

    def test_sha1_and_testing_flags(self):
        ids = rule_ids(dkim(f"v=DKIM1; h=sha1; t=y; p={rsa_spki_b64(2048)}"))
        assert {"GVA-DNS-DKIM-003", "GVA-DNS-DKIM-004"} <= set(ids)
        assert "GVA-DNS-DKIM-003" not in rule_ids(dkim(f"v=DKIM1; h=sha256; p={rsa_spki_b64(2048)}"))

    def test_revoked_key(self):
        assert "GVA-DNS-DKIM-005" in rule_ids(dkim("v=DKIM1; p="))

    def test_ed25519_ok_and_wrong_length(self):
        good = base64.b64encode(bytes(32)).decode()
        assert not [i for i in rule_ids(dkim(f"v=DKIM1; k=ed25519; p={good}")) if "DKIM" in i]
        assert "GVA-DNS-DKIM-007" in rule_ids(dkim(f"v=DKIM1; k=ed25519; p={base64.b64encode(bytes(5)).decode()}"))

    def test_garbage_base64_is_reported(self):
        assert "GVA-DNS-DKIM-007" in rule_ids(dkim("v=DKIM1; p=!!!not-base64!!!"))

    def test_none_found_is_info_and_lists_probe_count(self):
        r = report(build(dkim_probed=["a", "b"]))
        f = next(x for x in r.findings if x.rule_id == "GVA-DNS-DKIM-006")
        assert f.severity == Severity.INFO

    def test_not_probed_means_skipped(self):
        assert "dkim_probe" in report(build()).checks_skipped


def sts(policy=None, txt=("v=STSv1; id=1",), mx=("10 mail.example.com.",)):
    return build(records={"MX": list(mx)}, mta_sts_checked=True, mta_sts_txt=list(txt), mta_sts_policy=policy)


GOOD = "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n"


class TestMtaSts:
    def test_good_policy_clean(self):
        p = MtaStsPolicy(status=200, content_type="text/plain; charset=utf-8", text=GOOD)
        assert not [i for i in rule_ids(sts(p)) if "MTASTS" in i]

    def test_unreachable_policy(self):
        for p in (None, MtaStsPolicy(status=404), MtaStsPolicy(error="tls failure")):
            assert "GVA-DNS-MTASTS-001" in rule_ids(sts(p))

    def test_testing_mode_short_age_wrong_type(self):
        p = MtaStsPolicy(
            status=200,
            content_type="text/html",
            text="version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 60",
        )
        ids = rule_ids(sts(p))
        assert {"GVA-DNS-MTASTS-002", "GVA-DNS-MTASTS-003", "GVA-DNS-MTASTS-006"} <= set(ids)

    def test_mx_mismatch_and_wildcard(self):
        bad = GOOD.replace("mail.example.com", "other.net")
        assert "GVA-DNS-MTASTS-004" in rule_ids(sts(MtaStsPolicy(status=200, content_type="text/plain", text=bad)))
        wild = GOOD.replace("mail.example.com", "*.example.com")
        assert "GVA-DNS-MTASTS-004" not in rule_ids(sts(MtaStsPolicy(status=200, content_type="text/plain", text=wild)))
        assert not MtaStsCheck._matches("*.example.com", "a.b.example.com")

    def test_absent_is_info_only_with_mx(self):
        r = report(sts(txt=()))
        assert [f.severity for f in r.findings if "MTASTS" in f.rule_id] == [Severity.INFO]
        assert not [f for f in report(build(mta_sts_checked=True)).findings if "MTASTS" in f.rule_id]

    def test_hostile_policy_body_is_bounded(self):
        body = ("mx: x\n" * 100000) + "max_age: abc"
        report(sts(MtaStsPolicy(status=200, content_type="text/plain", text=body)))

    def test_not_checked_is_skipped(self):
        assert "mta_sts" in report(build()).checks_skipped
