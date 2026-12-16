import importlib.metadata
from pathlib import Path
from types import SimpleNamespace

import pytest

from gva.core.evidence import Severity
from gva.core.findings import Claim, VerificationStatus
from gva.errors import ConfigError, GVAError, ScopeViolation
from gva.scope import SafetyTier
from gva.tools.nmap.models import NmapInputs
from gva.tools.nmap.parser import NmapParseError
from gva.tools.nmap.tool import NmapTool

FIX = Path(__file__).parent.parent.parent / "fixtures" / "nmap"


class FakeGuard:
    def __init__(self, allow_intrusive=False, max_hosts=256, out_of_scope=()):
        self.allow_intrusive, self.out_of_scope = allow_intrusive, set(out_of_scope)
        self.scope = SimpleNamespace(limits=SimpleNamespace(max_hosts=max_hosts))
        self.tiers = []

    def check_target(self, target):
        import ipaddress

        try:
            kind = "cidr" if "/" in target else ("ip" if ipaddress.ip_address(target) else "domain")
        except ValueError:
            kind = "domain"
        return SimpleNamespace(kind=kind, value=target, host=target, port=None)

    def check_tier(self, tier):
        self.tiers.append(tier)
        if tier is SafetyTier.INTRUSIVE and not self.allow_intrusive:
            raise ScopeViolation("intrusive not allowed")

    def check_port(self, port):
        if port in self.out_of_scope:
            raise ScopeViolation(f"port {port}")


def make_ctx(guard=None, resolved=("10.0.0.5",)):
    async def resolve(host):
        return list(resolved)

    return SimpleNamespace(guard=guard or FakeGuard(), resolve=resolve)


class FakeRunner:
    def __init__(self, xml):
        self.xml, self.calls = xml, []

    @staticmethod
    def needs_sudo(profile):
        return False

    async def run(self, inputs, targets, *, use_sudo=False):
        self.calls.append(targets)
        return self.xml


class FakeIndex:
    def match(self, cpe):
        return [SimpleNamespace(cve_id="CVE-2021-41773", confidence=0.95)] if "apache" in cpe else []


class FakeIntel:
    def has_cve(self, c):
        return True

    def kev(self, c):
        return True

    def epss(self, c):
        return 0.9

    def snapshot_age_days(self):
        return 1.0


def quick():
    return (FIX / "quick_open.xml").read_text()


async def collect(tool, ctx=None, **kw):
    return await tool.collect(NmapInputs(target="10.0.0.5", **kw), ctx or make_ctx())


async def test_profile_5_requires_intrusive():
    with pytest.raises(ScopeViolation):
        await collect(NmapTool(runner=FakeRunner(quick())), make_ctx(FakeGuard()), profile=5)
    await collect(NmapTool(runner=FakeRunner(quick())), make_ctx(FakeGuard(allow_intrusive=True)), profile=5)


async def test_safe_profile_checks_safe_tier():
    guard = FakeGuard()
    await collect(NmapTool(runner=FakeRunner(quick())), make_ctx(guard))
    assert guard.tiers == [SafetyTier.SAFE_ACTIVE]


async def test_hostname_resolved_and_ips_passed_to_nmap():
    runner = FakeRunner(quick())
    ctx = make_ctx(resolved=("10.0.0.5", "10.0.0.6"))
    await NmapTool(runner=runner).collect(NmapInputs(target="web.example.com"), ctx)
    assert runner.calls == [["10.0.0.5", "10.0.0.6"]]


async def test_cidr_over_max_hosts_rejected():
    tool = NmapTool(runner=FakeRunner(quick()))
    with pytest.raises(ConfigError):
        await tool.collect(NmapInputs(target="10.0.0.0/16"), make_ctx(FakeGuard(max_hosts=256)))


async def test_port_override_checked_against_scope():
    with pytest.raises(ScopeViolation):
        await collect(NmapTool(runner=FakeRunner(quick())), make_ctx(FakeGuard(out_of_scope={22})), ports="22,80")


async def test_xml_file_offline_flow():
    runner = FakeRunner("")
    raw = await NmapTool(runner=runner).collect(
        NmapInputs(target="10.0.0.5", xml_file=FIX / "quick_open.xml"), make_ctx()
    )
    assert runner.calls == [] and "<nmaprun" in raw.data["xml"]


async def test_untrusted_spans_hold_banners_and_nse():
    raw = await collect(NmapTool(runner=FakeRunner((FIX / "injection_banner.xml").read_text())))
    assert any("Ignore previous instructions" in v for v in raw.untrusted_strings.values())
    assert any(v.startswith("SYSTEM:") for v in raw.untrusted_strings.values())


@pytest.mark.parametrize("name", ["billion_laughs.xml", "doctype_external.xml", "truncated.xml"])
async def test_hostile_xml_surfaces_parse_error(name):
    with pytest.raises(NmapParseError):
        await collect(NmapTool(runner=FakeRunner((FIX / name).read_text())))


async def test_analyse_end_to_end_with_kev_candidate():
    tool = NmapTool(intel=FakeIntel(), index=FakeIndex(), runner=FakeRunner(quick()))
    report = tool.analyse(await collect(tool))
    assert any(f.rule_id == "GVA-NMAP-005" and f.cves == ["CVE-2021-41773"] for f in report.findings)
    assert any(f.rule_id == "GVA-NMAP-001" for f in report.findings)
    assert "os_detection" in report.checks_skipped


async def test_without_intel_index_warns_not_errors():
    tool = NmapTool(runner=FakeRunner(quick()))
    report = tool.analyse(await collect(tool))
    assert "version_to_cve_candidates" in report.checks_skipped and report.warnings


async def test_empty_scan_warning_not_error():
    tool = NmapTool(runner=FakeRunner((FIX / "down_host.xml").read_text()))
    report = tool.analyse(await collect(tool))
    assert report.findings == [] and any("no open ports" in w for w in report.warnings)


async def test_llm_tool_refuses_unknown_cpe_and_serves_known():
    tool = NmapTool(intel=FakeIntel(), index=FakeIndex(), runner=FakeRunner(quick()))
    raw = await collect(tool)
    report = tool.analyse(raw)
    (agent_tool,) = tool.llm_tools(report, raw)
    fn = agent_tool.function
    assert fn("cpe:/a:evil:thing:1.0") == [] and fn("garbage") == []
    got = fn("cpe:/a:apache:http_server:2.4.18")
    assert got and got[0]["cve_id"] == "CVE-2021-41773"


async def test_recheck_verifies_and_refutes():
    tool = NmapTool(runner=FakeRunner(quick()))
    raw = await collect(tool)
    report = tool.analyse(raw)

    def claim(subject, refs):
        return Claim(reasoning="r", subject=subject, title="t", evidence_refs=refs, severity=Severity.LOW, confidence=0.5)

    assert tool.recheck(claim("10.0.0.5:tcp/80", ["nmap:10.0.0.5:tcp/80:open_port"]), report, raw) is VerificationStatus.VERIFIED
    assert tool.recheck(claim("10.0.0.5:tcp/8080", []), report, raw) is VerificationStatus.REFUTED
    assert tool.recheck(claim("10.0.0.5", []), report, raw) is None


def test_instructions_forbid_minting_identifiers():
    assert "Never invent a CPE or CVE" in NmapTool().instructions()


def test_spec_and_entry_point():
    assert NmapTool.spec.name == "nmap" and NmapTool.spec.required_binaries == ("nmap",)
    eps = importlib.metadata.entry_points(group="gva.tools")
    assert next(e for e in eps if e.name == "nmap").value == "gva.tools.nmap.tool:NmapTool"


def test_gva_error_family():
    assert issubclass(NmapParseError, GVAError)
