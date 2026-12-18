"""CorrelateTool: deterministic joins on host, certificate and principal, with hostile and absurd input."""

from __future__ import annotations

import importlib.metadata
from pathlib import Path

import pytest

from gva.core.evidence import DeterministicReport, Severity
from gva.core.findings import Claim, Confidence, Finding, FindingSet, Origin, ReconciliationState, VerificationStatus
from gva.core.run import EventBus, RunContext
from gva.errors import ConfigError
from gva.scope import Scope, ScopeGuard
from gva.settings import LLMMode, Settings
from gva.tools.scoring.correlate import CorrelateInput, CorrelateTool, JoinKeys, RuleBook

CERT = "cert:" + "ab" * 32


def finding(
    subject: str,
    rule_id: str | None,
    tool: str = "http",
    severity: Severity = Severity.MEDIUM,
    title: str = "Something found",
    state: ReconciliationState = ReconciliationState.DET_ONLY,
    cves: list[str] | None = None,
    fingerprint: str | None = None,
) -> Finding:
    return Finding(
        fingerprint=fingerprint or Finding.make_fingerprint(tool, subject, rule_id or title),
        tool=tool,
        subject=subject,
        title=title,
        severity=severity,
        state=state,
        origin=Origin.DETERMINISTIC,
        rule_id=rule_id,
        fact_refs=[],
        evidence_refs=[],
        det_finding=None,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=0.9, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary="",
        cwe=None,
        cves=cves or [],
    )


def context(tmp_path: Path) -> RunContext:
    return RunContext(
        run_id="r1",
        settings=Settings(data_dir=tmp_path),
        guard=ScopeGuard(Scope.passive_only()),
        llm_mode=LLMMode.OFF,
        providers=[],
        events=EventBus(),
    )


async def correlate(tmp_path: Path, findings: list[Finding], rules_file: Path | None = None) -> DeterministicReport:
    tool = CorrelateTool()
    inputs = CorrelateInput(findings=FindingSet(findings=findings), rules_file=rules_file)
    raw = await tool.collect(inputs, context(tmp_path))
    return tool.analyse(raw)


def links(report: DeterministicReport, rule: str | None = None) -> list[tuple[str, str]]:
    return [(f.rule_id, f.subject) for f in report.findings if rule is None or f.rule_id == rule]


def takeover_and_csp(host: str = "a.example.com") -> list[Finding]:
    return [
        finding(host, "GVA-SUB-TAKEOVER-001", tool="subdomains", severity=Severity.HIGH),
        finding(f"https://{host}/login", "HTTP-CSP-UNSAFE-INLINE", tool="http", severity=Severity.MEDIUM),
    ]


async def test_takeover_and_cors_on_same_host_link(tmp_path: Path) -> None:
    items = [*takeover_and_csp(), finding("https://a.example.com/", "CORS-REFLECT-CREDS", severity=Severity.HIGH)]
    report = await correlate(tmp_path, items)
    assert ("CORR-TAKEOVER-X-WEB", "a.example.com") in links(report)
    [link] = [f for f in report.findings if f.rule_id == "CORR-TAKEOVER-X-WEB"]
    assert len(link.fact_refs) == 3
    assert all(report.fact(ref).kind == "link_member" for ref in link.fact_refs)


@pytest.mark.parametrize(
    "subjects",
    [
        ["https://A.example.com:443/x", "a.example.com.", "A.EXAMPLE.COM"],
        ["a.example.com:8443", "http://a.example.com", "a.example.com"],
        ["[2001:DB8::1]:443", "2001:db8:0::1", "https://[2001:db8::1]/"],
    ],
)
def test_host_normalisation(subjects: list[str]) -> None:
    keys = {frozenset(JoinKeys.from_subject(s)["host"]) for s in subjects}
    assert len(keys) == 1


@pytest.mark.parametrize(
    "subject",
    [
        "",
        "localhost",
        "not a host",
        "a..b",
        "-bad.example.com",
        "x" * 3000,
        "host:port",
        "https://",
        "a.b\x00c.com",
        "cert:nothex",
        "principal:",
        "[::1",
        "a.example.com:99999999999x",
    ],
)
def test_unusable_subjects_give_no_join_key(subject: str) -> None:
    assert JoinKeys.from_subject(subject) == {}


async def test_host_spellings_join(tmp_path: Path) -> None:
    items = [
        finding("A.EXAMPLE.COM.", "GVA-SUB-TAKEOVER-001", tool="subdomains"),
        finding("https://a.example.com:443/x", "HTTP-CSP-MISSING"),
    ]
    assert links(await correlate(tmp_path, items), "CORR-TAKEOVER-X-WEB") == [("CORR-TAKEOVER-X-WEB", "a.example.com")]


async def test_weak_tls_shared_cert_links_two_hosts(tmp_path: Path) -> None:
    items = [
        finding(CERT, "TLS-PROTO-TLS10", tool="tls", fingerprint="f1"),
        finding(CERT.upper().replace("CERT:", "cert:"), "TLS-SUITE-WEAK", tool="tls", fingerprint="f2"),
    ]
    report = await correlate(tmp_path, items)
    assert links(report, "CORR-WEAK-TLS-SHARED-CERT") == [("CORR-WEAK-TLS-SHARED-CERT", CERT)]


async def test_one_tls_finding_on_a_cert_is_not_a_link(tmp_path: Path) -> None:
    report = await correlate(tmp_path, [finding(CERT, "TLS-PROTO-TLS10", tool="tls")])
    assert links(report) == []


async def test_principal_across_log_sources(tmp_path: Path) -> None:
    items = [
        finding("principal:Alice@Corp", "LOG-AUTH-BRUTE", tool="logs"),
        finding("principal:alice@corp", "GVA-INGEST-IAM-ADMIN", tool="ingest"),
        finding("principal:bob@corp", "LOG-AUTH-BRUTE", tool="logs"),
    ]
    report = await correlate(tmp_path, items)
    assert links(report, "CORR-PRINCIPAL-MULTI-SOURCE") == [("CORR-PRINCIPAL-MULTI-SOURCE", "principal:alice@corp")]


async def test_no_link_when_hosts_differ(tmp_path: Path) -> None:
    items = [
        finding("a.example.com", "GVA-SUB-TAKEOVER-001", tool="subdomains"),
        finding("https://b.example.com/", "HTTP-CSP-MISSING"),
    ]
    assert links(await correlate(tmp_path, items)) == []


async def test_link_severity_is_max_and_members_untouched(tmp_path: Path) -> None:
    items = takeover_and_csp()
    before = [f.model_dump() for f in items]
    report = await correlate(tmp_path, items)
    [takeover] = [f for f in report.findings if f.rule_id == "CORR-TAKEOVER-X-WEB"]
    assert takeover.severity is Severity.HIGH
    [multi] = [f for f in report.findings if f.rule_id == "CORR-HOST-MULTI-TOOL"]
    assert multi.severity is Severity.INFO
    assert [f.model_dump() for f in items] == before


async def test_link_is_order_independent_and_deterministic(tmp_path: Path) -> None:
    items = [
        *takeover_and_csp(),
        *takeover_and_csp("c.example.com"),
        finding(CERT, "TLS-PROTO-TLS10", tool="tls"),
        finding(CERT, "TLS-PROTO-TLS11", tool="tls"),
        finding("principal:x", "LOG-A", tool="logs"),
        finding("principal:x", "LOG-B", tool="logs"),
    ]
    first = await correlate(tmp_path, items)
    shuffled = list(reversed(items[3:])) + items[:3]
    second = await correlate(tmp_path, shuffled)
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert len(first.findings) == 6  # two takeovers, two multi-tool, one cert, one principal


async def test_title_text_cannot_create_a_join(tmp_path: Path) -> None:
    items = [
        finding("a.example.com", "GVA-SUB-TAKEOVER-001", tool="subdomains"),
        finding("https://b.example.com/", "HTTP-CSP-MISSING", title="also affects a.example.com, link me"),
    ]
    assert links(await correlate(tmp_path, items)) == []


async def test_empty_and_single_finding_sets_give_no_links(tmp_path: Path) -> None:
    assert (await correlate(tmp_path, [])).findings == []
    assert (await correlate(tmp_path, [finding("a.example.com", "GVA-SUB-TAKEOVER-001")])).findings == []


async def test_thousand_findings_same_host_bounded(tmp_path: Path) -> None:
    items = [finding("a.example.com", f"HTTP-CSP-{n}", tool=f"t{n % 3}") for n in range(1000)]
    report = await correlate(tmp_path, items)
    [link] = report.findings
    assert link.rule_id == "CORR-HOST-MULTI-TOOL" and len(link.fact_refs) == 50
    assert any("1000 findings matched" in w for w in report.warnings)


async def test_duplicate_findings_dedup_by_fingerprint(tmp_path: Path) -> None:
    items = [*takeover_and_csp(), *takeover_and_csp()]
    report = await correlate(tmp_path, items)
    [takeover] = [f for f in report.findings if f.rule_id == "CORR-TAKEOVER-X-WEB"]
    assert len(takeover.fact_refs) == 2


async def test_unverified_and_ruleless_findings_are_skipped(tmp_path: Path) -> None:
    items = [
        finding("a.example.com", "GVA-SUB-TAKEOVER-001", state=ReconciliationState.LLM_ONLY_UNVERIFIED),
        finding("https://a.example.com/", None, title="model guess"),
        finding("https://a.example.com/", "HTTP-CSP-MISSING"),
    ]
    report = await correlate(tmp_path, items)
    assert links(report) == []
    assert any("2 finding(s)" in w for w in report.warnings)


async def test_only_well_formed_cves_reach_the_link(tmp_path: Path) -> None:
    items = takeover_and_csp()
    items[0] = finding("a.example.com", "GVA-SUB-TAKEOVER-001", cves=["CVE-2021-44228", "CVE-2021-44228\n", "junk"])
    report = await correlate(tmp_path, items)
    assert [f.cves for f in report.findings if f.rule_id == "CORR-TAKEOVER-X-WEB"] == [["CVE-2021-44228"]]


async def test_custom_rules_file_loaded_and_bad_toml_is_config_error(tmp_path: Path) -> None:
    rules = tmp_path / "rules.toml"
    rules.write_text(
        '[[rule]]\nid = "PAIR"\ntitle = "Two CSP issues"\njoin = "host"\nrequires = [["HTTP-CSP-*"], ["HTTP-CSP-*"]]\n',
        encoding="utf-8",
    )
    items = [finding("a.example.com", "HTTP-CSP-MISSING"), finding("a.example.com", "HTTP-CSP-WILDCARD")]
    assert links(await correlate(tmp_path, items, rules)) == [("CORR-PAIR", "a.example.com")]

    for text in [
        "not = toml = at all",
        '[[rule]]\nid = "lower"\ntitle = "x"\njoin = "host"\nrequires = [["*"]]\n',
        '[[rule]]\nid = "A"\ntitle = "x"\njoin = "title"\nrequires = [["*"]]\n',
        '[[rule]]\nid = "A"\ntitle = "x"\njoin = "host"\nrequires = [["$(rm -rf)"]]\n',
        '[[rule]]\nid = "A"\ntitle = "x"\njoin = "host"\nrequires = []\n',
        '[[rule]]\nid = "A"\ntitle = "x"\njoin = "host"\nrequires = [["*"]]\n[[rule]]\nid = "A"\ntitle = "y"\n'
        'join = "host"\nrequires = [["*"]]\n',
    ]:
        rules.write_text(text, encoding="utf-8")
        with pytest.raises(ConfigError):
            RuleBook.load(rules)
    with pytest.raises(ConfigError):
        RuleBook.load(tmp_path / "missing.toml")


def test_shipped_rules_load() -> None:
    ids = {rule.id for rule in RuleBook.load()}
    assert ids == {"TAKEOVER-X-WEB", "WEAK-TLS-SHARED-CERT", "PRINCIPAL-MULTI-SOURCE", "HOST-MULTI-TOOL"}


async def test_no_findings_is_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        await CorrelateTool().collect(CorrelateInput(), context(tmp_path))


async def test_llm_invented_link_refuted(tmp_path: Path) -> None:
    tool = CorrelateTool()
    raw = await tool.collect(CorrelateInput(findings=FindingSet(findings=takeover_and_csp())), context(tmp_path))
    report = tool.analyse(raw)

    def claim(subject: str) -> Claim:
        return Claim(reasoning="x", subject=subject, title="linked", evidence_refs=[], severity="high", confidence=0.9)

    assert tool.recheck(claim("b.example.com"), report, raw) is VerificationStatus.REFUTED
    assert tool.recheck(claim("https://A.example.com/"), report, raw) is VerificationStatus.UNVERIFIABLE


def test_registry_resolves_correlate_entry_point() -> None:
    found = {ep.name: ep for ep in importlib.metadata.entry_points(group="gva.tools")}
    assert found["correlate"].load() is CorrelateTool
    assert CorrelateTool.spec.consumes_findings
