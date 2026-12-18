from pathlib import Path

from gva.core.evidence import DeterministicReport, Severity
from gva.tools.nmap.models import CandidateCVE, HostResult, ScanResult, ScriptResult, ServiceFinding
from gva.tools.nmap.parser import NmapXmlParser
from gva.tools.nmap.rules import ServiceRuleSet

FIX = Path(__file__).parent.parent.parent / "fixtures" / "nmap"
rules = ServiceRuleSet()


def scan(name):
    return NmapXmlParser().parse((FIX / name).read_text())


def run(name, candidates=None):
    result = scan(name)
    facts, findings = rules.evaluate(result, candidates or {})
    DeterministicReport(tool="nmap", subject="t", facts=facts, findings=findings)  # validates refs and unique ids
    return facts, findings


def ids(findings):
    return {(f.rule_id, f.subject) for f in findings}


def one_service(**kw):
    base = dict(host="10.0.0.1", port=1, protocol="tcp", state="open")
    svc = ServiceFinding(**{**base, **kw})
    return ScanResult(hosts=[HostResult(address="10.0.0.1", services=[svc])])


def test_telnet_open_flags_high():
    _, findings = run("quick_open.xml")
    telnet = next(f for f in findings if f.rule_id == "GVA-NMAP-001")
    assert telnet.subject == "10.0.0.5:tcp/23" and telnet.severity is Severity.HIGH


def test_closed_and_filtered_do_not_flag():
    _, findings = run("quick_open.xml")
    assert not any(f.subject.endswith(("/8080", "/445")) for f in findings)


def test_database_exposed():
    _, findings = run("quick_open.xml")
    assert ("GVA-NMAP-002", "10.0.0.5:tcp/3306") in ids(findings)


def test_old_version_low_confidence():
    _, findings = run("quick_open.xml")
    old = [f for f in findings if f.rule_id == "GVA-NMAP-007"]
    # OpenSSH 7.2 (before 7.4) and MySQL 5.7 (before 8.0) are old; Apache 2.4.18 is not.
    assert {f.subject for f in old} == {"10.0.0.5:tcp/22", "10.0.0.5:tcp/3306"}
    assert all(f.rule_confidence <= 0.3 for f in old)


def test_web_and_database_combination_fact():
    facts, _ = run("quick_open.xml")
    assert any(f.kind == "exposure_combination" for f in facts)


def test_ftp_anon_and_smb_critical():
    _, findings = run("vuln_scripts.xml")
    assert ("GVA-NMAP-003", "10.0.0.6:tcp/21") in ids(findings)
    smb = next(f for f in findings if f.rule_id == "GVA-NMAP-004" and f.subject.endswith("/445"))
    assert smb.severity is Severity.CRITICAL and smb.cves == ["CVE-2017-0143"]


def test_not_vulnerable_ignored_and_likely_is_medium():
    _, findings = run("vuln_scripts.xml")
    on_443 = [f for f in findings if f.subject.endswith("/443") and f.rule_id == "GVA-NMAP-004"]
    assert len(on_443) == 1 and on_443[0].severity is Severity.MEDIUM and on_443[0].rule_confidence <= 0.5


def test_kev_candidate_finding_carries_cve():
    result = scan("quick_open.xml")
    cand = CandidateCVE(
        cve_id="CVE-2021-41773",
        cpe="cpe:2.3:a:apache:http_server:2.4.18:*:*:*:*:*:*:*",
        match_basis="cpe_exact",
        confidence=0.5,
        backport_risk="high",
        kev=True,
        epss=0.9,
    )
    facts, findings = rules.evaluate(result, {"10.0.0.5:tcp/80": [cand]})
    f = next(f for f in findings if f.rule_id == "GVA-NMAP-005")
    assert f.cves == ["CVE-2021-41773"] and f.rule_confidence == 0.5
    assert all(ref in {x.fact_id for x in facts} for ref in f.fact_refs)


def test_high_epss_without_kev_is_medium():
    result = scan("quick_open.xml")
    cand = CandidateCVE(cve_id="CVE-2021-1", cpe="x", match_basis="cpe_range", confidence=0.3,
                        backport_risk="low", kev=False, epss=0.8)  # fmt: skip
    _, findings = rules.evaluate(result, {"10.0.0.5:tcp/80": [cand]})
    assert [f.severity for f in findings if f.rule_id == "GVA-NMAP-006"] == [Severity.MEDIUM]


def test_fact_ids_unique_across_hosts():
    facts, _ = run("multi_host.xml")
    assert len({f.fact_id for f in facts}) == len(facts)


def test_no_services_no_findings():
    for name in ("down_host.xml", "empty_run.xml"):
        _facts, findings = run(name)
        assert findings == []


def test_huge_script_output_capped_in_fact_value():
    big = one_service(scripts=[ScriptResult(script_id="banner", output="A" * 60000)], service="x")
    facts, _ = rules.evaluate(big, {})
    nse = next(f for f in facts if f.kind == "nse_script")
    assert len(nse.value["output"]) == 2048


def test_unparseable_version_never_crashes():
    svc = one_service(service="ssh", product="OpenSSH", version="weird..1")
    _, findings = rules.evaluate(svc, {})
    assert not any(f.rule_id == "GVA-NMAP-007" for f in findings)


def test_10k_ports_scales():
    services = [
        ServiceFinding(host="10.0.0.1", port=n, protocol="tcp", state="open", service="http") for n in range(1, 10001)
    ]
    facts, _ = rules.evaluate(ScanResult(hosts=[HostResult(address="10.0.0.1", services=services)]), {})
    assert len(facts) >= 10000
