import importlib.metadata
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from gva.core.evidence import Severity
from gva.core.findings import Claim, VerificationStatus
from gva.core.run import EventBus, RunContext
from gva.errors import ConfigError, GVAError, ScopeViolation
from gva.intel.store import IntelStore
from gva.scope import Limits, SafetyPolicy, SafetyTier, Scope, ScopeGuard, ScopeRules
from gva.tools.nmap.models import NmapInputs
from gva.tools.nmap.parser import NmapParseError
from gva.tools.nmap.profiles import PROFILES
from gva.tools.nmap.tool import NmapTool

FIX = Path(__file__).parent.parent.parent / "fixtures" / "nmap"
# A tool built without intel or an index opens settings.intel_db at collect time. The fake contexts point
# it at a file that does not exist, so tests that bring their own fakes never read a real snapshot.
NO_INTEL = FIX / "no-intel-here.db"


class FakeGuard:
    def __init__(self, allow_intrusive=False, max_hosts=256, out_of_scope=()):
        self.allow_intrusive, self.out_of_scope = allow_intrusive, set(out_of_scope)
        self.limits = Limits(max_hosts=max_hosts)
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


def make_ctx(guard=None, resolved=("10.0.0.5",), intel_db=NO_INTEL):
    async def resolve(host):
        return list(resolved)

    return SimpleNamespace(guard=guard or FakeGuard(), resolve=resolve, settings=SimpleNamespace(intel_db=intel_db))


class FakeRunner:
    def __init__(self, xml):
        self.xml, self.calls, self.scan_args = xml, [], []

    @staticmethod
    def needs_sudo(profile):
        return False

    async def run(self, inputs, targets, *, use_sudo=False, scan_args=None):
        self.calls.append(targets)
        self.scan_args.append(scan_args)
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
    assert runner.calls == [] and "<nmaprun" in raw.data["xml"][0]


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
        return Claim(
            reasoning="r", subject=subject, title="t", evidence_refs=refs, severity=Severity.LOW, confidence=0.5
        )

    cited = claim("10.0.0.5:tcp/80", ["nmap:10.0.0.5:tcp/80:open_port"])
    assert tool.recheck(cited, report, raw) is VerificationStatus.VERIFIED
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


# ---- against the real ScopeGuard and RunContext -------------------------------------------


def real_ctx(allow_cidrs=("10.0.0.0/24",), ports=(), deny_ports=(), max_hosts=256, intrusive=False):
    scope = Scope(
        allow=ScopeRules(cidrs=list(allow_cidrs), ports=list(ports)),
        deny=ScopeRules(ports=list(deny_ports)),
        safety=SafetyPolicy(allow_intrusive=intrusive),
        limits=Limits(max_hosts=max_hosts),
    )
    guard = ScopeGuard(scope, allow_intrusive_flag=intrusive)
    settings = SimpleNamespace(intel_db=NO_INTEL)
    return RunContext(run_id="r1", settings=settings, guard=guard, llm_mode="off", providers=[], events=EventBus())


async def test_real_guard_max_hosts_from_limits():
    runner = FakeRunner(quick())
    tool = NmapTool(runner=runner)
    with pytest.raises(ConfigError, match="above the scope limit of 16"):
        await tool.collect(NmapInputs(target="10.0.0.0/24"), real_ctx(max_hosts=16))
    await tool.collect(NmapInputs(target="10.0.0.0/28"), real_ctx(max_hosts=16))
    assert runner.calls == [["10.0.0.0/28"]]


async def test_real_guard_refuses_out_of_scope_target_and_intrusive_profile():
    tool = NmapTool(runner=FakeRunner(quick()))
    with pytest.raises(ScopeViolation):
        await tool.collect(NmapInputs(target="10.0.1.5"), real_ctx())
    with pytest.raises(ScopeViolation, match="intrusive"):
        await tool.collect(NmapInputs(target="10.0.0.5", profile=6), real_ctx())
    await tool.collect(NmapInputs(target="10.0.0.5", profile=6), real_ctx(intrusive=True))


async def test_real_guard_port_rules_reach_profile_ports():
    runner = FakeRunner(quick())
    tool = NmapTool(runner=runner)
    raw = await tool.collect(NmapInputs(target="10.0.0.5"), real_ctx(ports=[22, 80]))
    args = runner.scan_args[0]
    assert args[args.index("--exclude-ports") + 1] == "1-21,23-79,81-65535"
    assert any("exclude-ports" in w for w in tool.analyse(raw).warnings)


async def test_real_guard_profile_list_filtered_and_refused():
    runner = FakeRunner(quick())
    await NmapTool(runner=runner).collect(NmapInputs(target="10.0.0.5", profile=4), real_ctx(ports=[443]))
    assert runner.scan_args[0][runner.scan_args[0].index("-p") + 1] == "443"
    with pytest.raises(ScopeViolation):
        await NmapTool(runner=FakeRunner(quick())).collect(
            NmapInputs(target="10.0.0.5", profile=4), real_ctx(ports=[22])
        )


async def test_real_guard_denied_override_port_refused_before_running():
    runner = FakeRunner(quick())
    with pytest.raises(ScopeViolation):
        await NmapTool(runner=runner).collect(NmapInputs(target="10.0.0.5", ports="22,80"), real_ctx(deny_ports=[22]))
    assert runner.calls == []


async def test_no_port_rules_profile_args_unchanged():
    runner = FakeRunner(quick())
    await NmapTool(runner=runner).collect(NmapInputs(target="10.0.0.5"), real_ctx())
    assert runner.scan_args == [list(PROFILES[1].args)]


async def test_url_with_ip_literal_needs_no_dns(monkeypatch):
    async def no_dns(name):
        raise AssertionError("an IP literal must not be resolved")

    monkeypatch.setattr(RunContext, "_lookup", staticmethod(no_dns))
    runner = FakeRunner(quick())
    await NmapTool(runner=runner).collect(NmapInputs(target="http://10.0.0.5/app"), real_ctx())
    assert runner.calls == [["10.0.0.5"]]


async def test_ipv6_target_scanned_as_ipv6():
    runner = FakeRunner((FIX / "ipv6.xml").read_text())
    tool = NmapTool(runner=runner)
    raw = await tool.collect(NmapInputs(target="2001:db8::1"), real_ctx(allow_cidrs=["2001:db8::/32"]))
    assert runner.calls == [["2001:db8::1"]]
    assert any(f.subject == "2001:db8::1:tcp/22" for f in tool.analyse(raw).facts)


async def test_name_with_both_families_scanned_in_two_runs():
    runner = FakeRunner(quick())
    tool = NmapTool(runner=runner)
    ctx = make_ctx(resolved=("10.0.0.5", "2001:db8::5", "10.0.0.5"))
    raw = await tool.collect(NmapInputs(target="web.example.com"), ctx)
    assert runner.calls == [["10.0.0.5"], ["2001:db8::5"]]
    report = tool.analyse(raw)  # the same host in both documents is merged, not duplicated
    assert len([f for f in report.facts if f.kind == "open_port" and f.subject == "10.0.0.5:tcp/22"]) == 1
    assert any("more than once" in w for w in report.warnings)


async def test_resolved_addresses_limited_by_max_hosts():
    ctx = make_ctx(guard=FakeGuard(max_hosts=2), resolved=("10.0.0.5", "10.0.0.6", "10.0.0.7"))
    with pytest.raises(ConfigError):
        await NmapTool(runner=FakeRunner(quick())).collect(NmapInputs(target="web.example.com"), ctx)


async def test_missing_or_unreadable_xml_file_is_config_error(tmp_path):
    tool = NmapTool(runner=FakeRunner(""))
    with pytest.raises(ConfigError):
        await tool.collect(NmapInputs(target="10.0.0.5", xml_file=tmp_path / "nope.xml"), make_ctx())
    with pytest.raises(ConfigError):
        await tool.collect(NmapInputs(target="10.0.0.5", xml_file=tmp_path), make_ctx())


async def test_hostile_duplicates_do_not_duplicate_fact_ids():
    runner = FakeRunner((FIX / "duplicates.xml").read_text())
    tool = NmapTool(intel=FakeIntel(), index=FakeIndex(), runner=runner)
    raw = await collect(tool)
    report = tool.analyse(raw)
    ids = [f.fact_id for f in report.facts]
    assert len(ids) == len(set(ids))
    assert len([f for f in report.facts if f.kind == "open_port"]) == 2
    assert any("more than once" in w for w in report.warnings)


async def test_nse_cves_must_be_known_to_intel():
    class PickyIntel(FakeIntel):
        def has_cve(self, c):
            return c == "CVE-2017-0144"

    def nse_cves(intel):
        tool = NmapTool(intel=intel, runner=FakeRunner((FIX / "vuln_scripts.xml").read_text()))
        report = tool.analyse(raw)
        return {c for f in report.findings if f.rule_id == "GVA-NMAP-004" for c in f.cves}

    raw = await collect(NmapTool(runner=FakeRunner((FIX / "vuln_scripts.xml").read_text())))
    assert nse_cves(FakeIntel()) == {"CVE-2017-0143"}
    assert nse_cves(PickyIntel()) == set()


# ---- the local intel snapshot opened from settings -----------------------------------------


def write_intel_db(path):
    """A small real intel snapshot that knows one Apache httpd CVE, listed in KEV."""
    store = IntelStore.open(path)
    with store.transaction() as conn:
        conn.execute("INSERT INTO cve VALUES('CVE-2021-41773','2021-10-05',NULL,'path traversal')")
        conn.execute("INSERT INTO kev VALUES('CVE-2021-41773','2021-11-03')")
        conn.execute("INSERT INTO epss VALUES('CVE-2021-41773',0.97,0.99,'2026-12-01')")
        conn.execute("INSERT INTO meta VALUES('nvd_fetched',?)", (str(time.time()),))
        conn.execute(
            "INSERT INTO cve_cpe VALUES('CVE-2021-41773','cpe:2.3:a:apache:http_server:2.4.18:*:*:*:*:*:*:*',1,"
            "NULL,NULL,NULL,NULL)"
        )
    store.close()
    return path


async def test_auto_intel_uses_the_snapshot_named_in_settings(tmp_path):
    tool = NmapTool(runner=FakeRunner(quick()))
    report = tool.analyse(await collect(tool, make_ctx(intel_db=write_intel_db(tmp_path / "intel.db"))))
    assert tool.matcher.available
    assert "version_to_cve_candidates" not in report.checks_skipped
    assert any(f.rule_id == "GVA-NMAP-005" and f.cves == ["CVE-2021-41773"] for f in report.findings)
    candidates = [f.value for f in report.facts if f.kind == "cve_candidate"]
    assert any(c["cve_id"] == "CVE-2021-41773" and c["kev"] is True for c in candidates)


async def test_auto_intel_without_a_snapshot_skips_candidates_and_says_so(tmp_path):
    tool = NmapTool(runner=FakeRunner(quick()))
    report = tool.analyse(await collect(tool, make_ctx(intel_db=tmp_path / "missing.db")))
    assert not tool.matcher.available and tool.intel is None
    assert "version_to_cve_candidates" in report.checks_skipped
    assert any("no intel index is available" in w for w in report.warnings)
    assert not (tmp_path / "missing.db").exists()  # looking for the snapshot never creates one


@pytest.mark.parametrize("content", [b"this is not a database", b"SQLite format 3\x00" + b"\xff" * 200, b""])
async def test_auto_intel_with_a_corrupt_snapshot_does_not_crash(tmp_path, content):
    path = tmp_path / "intel.db"
    path.write_bytes(content)
    tool = NmapTool(runner=FakeRunner(quick()))
    report = tool.analyse(await collect(tool, make_ctx(intel_db=path)))
    assert not tool.matcher.available
    assert "version_to_cve_candidates" in report.checks_skipped
    assert any(f.kind == "open_port" for f in report.facts)


async def test_given_fakes_are_never_replaced_by_the_snapshot(tmp_path):
    tool = NmapTool(intel=FakeIntel(), index=FakeIndex(), runner=FakeRunner(quick()))
    index = tool.matcher.index
    await collect(tool, make_ctx(intel_db=write_intel_db(tmp_path / "intel.db")))
    assert tool.matcher.index is index and isinstance(tool.intel, FakeIntel)
