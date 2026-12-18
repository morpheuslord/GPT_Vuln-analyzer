"""TLS rule engine: one case per rule, profile switching, boundaries and hostile values."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from gva.core.evidence import DeterministicReport
from gva.tools.tls.checks import TlsChecker
from gva.tools.tls.models import CertInfo, CipherEntry, TlsObservation, VulnResult
from gva.tools.tls.profiles import ProfileCatalog
from tests.tools.fakes import FakeStandards

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
HOST = "example.com"


def cert(**kw: object) -> CertInfo:
    base: dict[str, object] = dict(
        subject_cn=HOST,
        sans=[HOST, "www.example.com"],
        issuer="CN=Test CA",
        not_before=NOW - timedelta(days=30),
        not_after=NOW + timedelta(days=60),
        key_type="RSA",
        key_bits=2048,
        sig_alg="sha256WithRSAEncryption",
        chain_trusted=True,
        hostname_match=None,
    )
    base.update(kw)
    return CertInfo(**base)  # type: ignore[arg-type]


def good(**kw: object) -> TlsObservation:
    base: dict[str, object] = dict(
        engine="testssl",
        protocols={
            "SSLv2": False,
            "SSLv3": False,
            "TLSv1.0": False,
            "TLSv1.1": False,
            "TLSv1.2": True,
            "TLSv1.3": True,
        },
        ciphers={
            "TLSv1.2": [CipherEntry(name="ECDHE-RSA-AES128-GCM-SHA256", bits=128, forward_secrecy=True)],
            "TLSv1.3": [CipherEntry(name="TLS_AES_128_GCM_SHA256", bits=128, forward_secrecy=True)],
        },
        certificate=cert(),
        ocsp_stapling=True,
        hsts_max_age=63_072_000,
        hsts_include_subdomains=True,
        vulnerabilities={"HEARTBLEED": VulnResult(vulnerable=False)},
    )
    base.update(kw)
    return TlsObservation(**base)  # type: ignore[arg-type]


def run(
    obs: TlsObservation, profile: str = "intermediate", host: str = HOST, now: datetime = NOW
) -> DeterministicReport:
    return TlsChecker(ProfileCatalog.get(profile), now).check(obs, f"{host}:443", host)


def ids(report: DeterministicReport) -> set[str]:
    return {f.rule_id for f in report.findings}


def test_clean_server_has_no_findings_and_names_profile() -> None:
    report = run(good())
    assert not report.findings
    assert report.fact("tls.profile.name").value == "intermediate" and report.fact("tls.profile.version").value == "5.7"


@pytest.mark.parametrize(
    ("proto", "rule", "severity"),
    [
        ("SSLv2", "TLS-PROTO-SSL2", "CRITICAL"),
        ("SSLv3", "TLS-PROTO-SSL3", "HIGH"),
        ("TLSv1.0", "TLS-PROTO-TLS10", "HIGH"),
        ("TLSv1.1", "TLS-PROTO-TLS11", "HIGH"),
    ],
)
def test_deprecated_protocols(proto: str, rule: str, severity: str) -> None:
    obs = good()
    obs.protocols[proto] = True
    finding = next(f for f in run(obs).findings if f.rule_id == rule)
    assert finding.severity.name == severity and finding.rule_source == "RFC 8996"


def test_old_profile_still_reports_rfc_8996_protocols() -> None:
    obs = good()
    obs.protocols["TLSv1.0"] = True
    report = run(obs, "old")
    assert "TLS-PROTO-TLS10" in ids(report) and "TLS-PROFILE-PROTO" not in ids(report)
    assert "old profile" in next(f for f in report.findings if f.rule_id == "TLS-PROTO-TLS10").description


def test_no_modern_protocol() -> None:
    obs = good()
    obs.protocols.update({"TLSv1.2": False, "TLSv1.3": False})
    assert "TLS-PROTO-NONE12" in ids(run(obs))
    obs.protocols["TLSv1.3"] = None
    assert "TLS-PROTO-NONE12" not in ids(run(obs))


def test_profile_switch_changes_outcome() -> None:
    obs = good()
    obs.protocols["TLSv1.3"] = False
    assert "TLS-PROTO-NO13" in ids(run(obs, "intermediate"))
    assert "TLS-PROTO-NO13" not in ids(run(obs, "old"))
    assert "TLS-PROFILE-PROTO" in ids(run(good(), "modern"))  # TLS 1.2 is outside the modern profile
    assert "TLS-PROFILE-PROTO" not in ids(run(good(), "intermediate"))


def test_suite_rules() -> None:
    obs = good()
    obs.ciphers["TLSv1.2"] += [
        CipherEntry(name="DES-CBC3-SHA", bits=168, forward_secrecy=False),
        CipherEntry(name="AES128-SHA", bits=128, forward_secrecy=False),
        CipherEntry(name="RC4-SHA", bits=128, forward_secrecy=False),
    ]
    report = run(obs)
    assert {"TLS-SUITE-WEAK", "TLS-SUITE-NOFS", "TLS-PROFILE-SUITE"} <= ids(report)
    weak = next(f for f in report.findings if f.rule_id == "TLS-SUITE-WEAK")
    assert len(weak.fact_refs) == 2


def test_server_order_not_enforced() -> None:
    assert "TLS-ORDER" in ids(run(good(server_cipher_order=False)))
    assert "TLS-ORDER" not in ids(run(good(server_cipher_order=None)))


@pytest.mark.parametrize(
    ("delta", "expected", "severity"),
    [
        (timedelta(seconds=-1), "TLS-CERT-EXPIRED", "HIGH"),
        (timedelta(0), "TLS-CERT-EXPIRES-SOON", "HIGH"),
        (timedelta(days=7), "TLS-CERT-EXPIRES-SOON", "HIGH"),
        (timedelta(days=7, seconds=1), "TLS-CERT-EXPIRES-SOON", "MEDIUM"),
        (timedelta(days=30), "TLS-CERT-EXPIRES-SOON", "MEDIUM"),
        (timedelta(days=30, seconds=1), None, None),
    ],
)
def test_expiry_boundaries(delta: timedelta, expected: str | None, severity: str | None) -> None:
    report = run(good(certificate=cert(not_after=NOW + delta, not_before=NOW + delta - timedelta(days=90))))
    found = [f for f in report.findings if f.rule_id.startswith(("TLS-CERT-EXP",))]
    if expected is None:
        assert not found
    else:
        assert found[0].rule_id == expected and found[0].severity.name == severity


@pytest.mark.parametrize(("days", "severity"), [(366, None), (367, "LOW"), (398, "LOW"), (399, "MEDIUM")])
def test_leaf_lifetime(days: int, severity: str | None) -> None:
    start = NOW - timedelta(days=10)
    report = run(good(certificate=cert(not_before=start, not_after=start + timedelta(days=days))))
    found = [f for f in report.findings if f.rule_id == "TLS-CERT-LIFETIME"]
    assert (found[0].severity.name if found else None) == severity


@pytest.mark.parametrize(
    ("host", "names", "expected"),
    [
        ("example.com", ["example.com"], True),
        ("EXAMPLE.com.", ["example.com"], True),
        ("a.example.com", ["*.example.com"], True),
        ("a.b.example.com", ["*.example.com"], False),
        ("example.com", ["*.example.com"], False),
        ("evil.com", ["*.com"], False),
        ("a.com", ["*.com"], False),
        ("a.example.com", ["*.*.com"], False),
        ("xn--bcher-kva.example", ["xn--bcher-kva.example"], True),
        ("127.0.0.1", ["127.0.0.1"], True),
        ("127.0.0.1", ["example.com"], False),
        ("example.com", [], False),
        ("sub.example.com", ["a*.example.com"], False),
    ],
)
def test_hostname_matching(host: str, names: list[str], expected: bool) -> None:
    assert TlsChecker.matches_host(host, cert(subject_cn=None, sans=names)) is expected


def test_san_wins_over_cn() -> None:
    assert not TlsChecker.matches_host("example.com", cert(subject_cn="example.com", sans=["other.test"]))
    assert TlsChecker.matches_host("example.com", cert(subject_cn="example.com", sans=[]))


def test_hostname_rule_uses_engine_answer_when_given() -> None:
    assert "TLS-CERT-HOSTNAME" in ids(run(good(certificate=cert(hostname_match=False))))
    assert "TLS-CERT-HOSTNAME" not in ids(run(good(certificate=cert(hostname_match=True, sans=["x.test"]))))
    assert "TLS-CERT-HOSTNAME" in ids(run(good(certificate=cert(sans=["x.test"], subject_cn="x.test"))))


def test_chain_rules() -> None:
    assert "TLS-CERT-CHAIN" in ids(run(good(certificate=cert(chain_trusted=False, chain_issues=["self-signed"]))))
    report = run(good(certificate=cert(chain_trusted=None)))
    assert "TLS-CERT-CHAIN" not in ids(report) and any("chain trust" in s for s in report.checks_skipped)


@pytest.mark.parametrize(
    ("kind", "bits", "flagged"),
    [
        ("RSA", 2048, False),
        ("RSA", 2047, True),
        ("RSA", 1024, True),
        ("EC", 256, False),
        ("EC", 224, True),
        ("DSA", 2048, True),
    ],
)
def test_key_size(kind: str, bits: int, flagged: bool) -> None:
    assert ("TLS-CERT-KEY" in ids(run(good(certificate=cert(key_type=kind, key_bits=bits))))) is flagged


@pytest.mark.parametrize(
    ("sig", "flagged"),
    [
        ("sha1WithRSAEncryption", True),
        ("SHA1 with RSA", True),
        ("md5WithRSA", True),
        ("sha256WithRSAEncryption", False),
        (None, False),
        ("ecdsa-with-SHA384", False),
    ],
)
def test_signature_algorithm(sig: str | None, flagged: bool) -> None:
    assert ("TLS-CERT-SIG" in ids(run(good(certificate=cert(sig_alg=sig))))) is flagged


def test_ocsp_and_hsts() -> None:
    assert "TLS-OCSP" in ids(run(good(ocsp_stapling=False)))
    assert "TLS-OCSP" not in ids(run(good(ocsp_stapling=None)))
    assert "TLS-HSTS-MISSING" in ids(run(good(hsts_max_age=0)))
    assert "TLS-HSTS-WEAK" in ids(run(good(hsts_max_age=3600)))
    assert not {"TLS-HSTS-MISSING", "TLS-HSTS-WEAK"} & ids(run(good(hsts_max_age=None)))


@pytest.mark.parametrize(
    "name",
    ["HEARTBLEED", "ROBOT", "SWEET32", "LOGJAM", "POODLE", "FREAK", "DROWN", "BEAST", "CRIME", "BREACH", "LUCKY13"],
)
def test_named_vulnerabilities(name: str) -> None:
    report = run(good(vulnerabilities={name: VulnResult(vulnerable=True, detail="VULNERABLE")}))
    assert f"TLS-VULN-{name}" in ids(report)


def test_vulnerability_titles_report_rather_than_claim_exploitation() -> None:
    report = run(good(vulnerabilities={"ROBOT": VulnResult(vulnerable=True)}))
    assert all("exploitable" not in f.title.lower() for f in report.findings)


def test_heartbleed_is_critical_with_cve() -> None:
    finding = run(good(vulnerabilities={"HEARTBLEED": VulnResult(vulnerable=True)})).findings[0]
    assert finding.severity.name == "CRITICAL" and finding.cves == ["CVE-2014-0160"]


def test_not_checked_vulnerability_never_becomes_a_finding() -> None:
    report = run(
        good(vulnerabilities={"HEARTBLEED": VulnResult(vulnerable=None)}, skipped=["Heartbleed: requires testssl.sh"])
    )
    assert not report.findings and "Heartbleed: requires testssl.sh" in report.checks_skipped


def test_builtin_engine_adds_limited_notice() -> None:
    report = run(good(engine="builtin", skipped=["a", "b"]))
    assert "TLS-ENGINE-LIMITED" in ids(report) and report.checks_skipped == ["a", "b"]


def test_missing_certificate_is_skipped_not_clean() -> None:
    report = run(good(certificate=None))
    assert any("certificate" in s for s in report.checks_skipped)


def test_absurd_inputs() -> None:
    many = [CipherEntry(name=f"CIPHER-{i}") for i in range(5000)]
    report = run(good(ciphers={"TLSv1.2": many}))
    assert len(report.facts) < 700
    hostile = cert(subject_cn="\x1b[31m[bold]x", sans=["a" * 5000] * 3, issuer="'; drop table")
    run(good(certificate=hostile))
    run(good(protocols={}, ciphers={}, certificate=None, vulnerabilities={}))


def test_remediation_text_passes_deny_list() -> None:
    obs = good(
        protocols={"SSLv2": True, "SSLv3": True, "TLSv1.0": True, "TLSv1.1": True, "TLSv1.2": True, "TLSv1.3": False},
        ciphers={"TLSv1.2": [CipherEntry(name="RC4-SHA", forward_secrecy=False), CipherEntry(name="DES-CBC3-SHA")]},
        certificate=cert(
            key_bits=1024,
            sig_alg="sha1WithRSA",
            chain_trusted=False,
            sans=["z.test"],
            subject_cn="z.test",
            not_after=NOW - timedelta(days=1),
        ),
        ocsp_stapling=False,
        hsts_max_age=0,
        server_cipher_order=False,
        vulnerabilities={n: VulnResult(vulnerable=True) for n in ("HEARTBLEED", "ROBOT", "BEAST")},
    )
    standards = FakeStandards()
    for modern in ("modern", "intermediate", "old"):
        for finding in run(obs, modern).findings:
            text = f"{finding.title} {finding.description} {finding.remediation}"
            assert not standards.deprecated_advice(text), finding.rule_id


def test_deterministic() -> None:
    obs = good(protocols={"TLSv1.0": True, "TLSv1.2": True, "TLSv1.3": True})
    assert run(obs).model_dump_json() == run(obs).model_dump_json()
