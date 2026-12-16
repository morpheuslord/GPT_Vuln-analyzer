"""Deterministic checks over parsed nmap results: facts first, then findings that cite them."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

from gva.core.evidence import DetFinding, Fact, Severity
from gva.tools.nmap.models import CandidateCVE, HostResult, ScanResult, ServiceFinding

RULE_SOURCE = "gva"
RULE_VERSION = "1"
VALUE_CAP = 2048

CLEARTEXT = {"telnet": 23, "ftp": 21, "rlogin": 513, "rsh": 514, "shell": 514, "tftp": 69, "vnc": 5900, "snmp": 161}
EXPOSED = {
    "ms-wbt-server": 3389, "microsoft-ds": 445, "wsman": 5985, "wsmans": 5986, "mysql": 3306, "postgresql": 5432,
    "mongodb": 27017, "redis": 6379, "elasticsearch": 9200, "docker": 2375, "etcd-client": 2379,
    "kubelet": 10250, "memcache": 11211, "ms-sql-s": 1433, "oracle": 1521,
}  # fmt: skip
DB_SERVICES = frozenset({"mysql", "postgresql", "mongodb", "redis", "elasticsearch", "ms-sql-s", "oracle", "memcache"})
WEB_SERVICES = frozenset({"http", "https", "http-proxy", "http-alt", "ssl/http"})
# Vulnerabilities that are remotely exploitable without credentials get CRITICAL.
CRITICAL_SCRIPTS = frozenset({"smb-vuln-ms17-010", "smb-vuln-ms08-067", "ssl-heartbleed", "http-vuln-cve2017-5638"})
# (product keyword, first version still supported). Banner versions can be backported, so confidence stays low.
OLD_VERSIONS = {"openssh": "7.4", "apache httpd": "2.4", "mysql": "8.0"}

_VULN_SCRIPT = re.compile(r"(^|-)vuln|^ssl-(heartbleed|poodle|ccs-injection|dh-params)|^sslv2-drown")
_VULNERABLE = re.compile(r"State:\s*VULNERABLE", re.I)
_LIKELY = re.compile(r"State:\s*LIKELY VULNERABLE", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_NUMERIC_VERSION = re.compile(r"^\d+(\.\d+)*")


class ServiceRuleSet:
    """Turns a scan into typed facts and rule-based findings. Pure: no I/O."""

    def evaluate(
        self, scan: ScanResult, candidates: dict[str, list[CandidateCVE]]
    ) -> tuple[list[Fact], list[DetFinding]]:
        """Facts for every open service plus findings. ``candidates`` is keyed by ``ServiceFinding.key``."""
        facts: list[Fact] = []
        findings: list[DetFinding] = []
        for host in scan.hosts:
            self._host_facts(host, facts)
            open_services = [s for s in host.services if s.state == "open"]
            for service in open_services:
                refs = self._service_facts(service, facts)
                cands = candidates.get(service.key, [])
                self._candidate_facts(service, cands, facts, refs)
                findings += self._service_findings(service, refs, cands)
            self._combination_fact(host, open_services, facts)
        return facts, findings

    # ---- facts -------------------------------------------------------------

    @staticmethod
    def _fid(service: ServiceFinding, kind: str) -> str:
        return f"nmap:{service.key}:{kind}"

    def _host_facts(self, host: HostResult, facts: list[Fact]) -> None:
        if host.os_matches:
            facts.append(
                Fact(
                    fact_id=f"nmap:{host.address}:os_match", kind="os_match", subject=host.address,
                    value=host.os_matches[0][:VALUE_CAP], source="nmap",
                )
            )  # fmt: skip

    def _service_facts(self, service: ServiceFinding, facts: list[Fact]) -> dict[str, str]:
        """Add the per-port facts and return a kind -> fact_id map for rules to cite."""
        refs = {"open_port": self._fid(service, "open_port")}
        facts.append(
            Fact(
                fact_id=refs["open_port"], kind="open_port", subject=service.key,
                value={"service": service.service, "state": service.state}, source="nmap",
            )
        )  # fmt: skip
        if service.product or service.version:
            refs["service_version"] = self._fid(service, "service_version")
            facts.append(
                Fact(
                    fact_id=refs["service_version"], kind="service_version", subject=service.key,
                    value={"product": service.product, "version": service.version, "extrainfo": service.extrainfo},
                    source="nmap",
                )
            )  # fmt: skip
        for n, cpe in enumerate(service.cpe):
            facts.append(
                Fact(fact_id=self._fid(service, f"cpe{n}"), kind="cpe", subject=service.key, value=cpe, source="nmap")
            )
        for script in service.scripts:
            fid = self._fid(service, f"nse:{script.script_id}")
            refs[f"nse:{script.script_id}"] = fid
            facts.append(
                Fact(
                    fact_id=fid, kind="nse_script", subject=service.key,
                    value={"script": script.script_id, "output": script.output[:VALUE_CAP]},
                    source="nmap-nse", raw_span=fid,
                )
            )  # fmt: skip
        return refs

    def _candidate_facts(
        self, service: ServiceFinding, cands: list[CandidateCVE], facts: list[Fact], refs: dict[str, str]
    ) -> None:
        for cand in cands:
            fid = self._fid(service, f"cve:{cand.cve_id}")
            refs[f"cve:{cand.cve_id}"] = fid
            facts.append(
                Fact(
                    fact_id=fid, kind="cve_candidate", subject=service.key,
                    value=cand.model_dump(mode="json"), source="intel",
                )
            )  # fmt: skip

    def _combination_fact(self, host: HostResult, open_services: list[ServiceFinding], facts: list[Fact]) -> None:
        web = [s for s in open_services if (s.service or "") in WEB_SERVICES]
        dbs = [s for s in open_services if (s.service or "") in DB_SERVICES]
        if web and dbs:
            facts.append(
                Fact(
                    fact_id=f"nmap:{host.address}:web_and_database", kind="exposure_combination", subject=host.address,
                    value={"web_ports": [s.port for s in web], "database_ports": [s.port for s in dbs]},
                    source="gva",
                )
            )  # fmt: skip

    # ---- findings ----------------------------------------------------------

    def _finding(
        self, rule: str, title: str, service: ServiceFinding, severity: Severity, confidence: float,
        refs: list[str], **extra: object,
    ) -> DetFinding:  # fmt: skip
        return DetFinding(
            rule_id=f"GVA-NMAP-{rule}", rule_source=RULE_SOURCE, rule_version=RULE_VERSION, title=title,
            severity=severity, subject=service.key, fact_refs=refs, rule_confidence=confidence, **extra,
        )  # fmt: skip

    def _service_findings(
        self, service: ServiceFinding, refs: dict[str, str], cands: list[CandidateCVE]
    ) -> list[DetFinding]:
        found: list[DetFinding] = []
        name = (service.service or "").lower()
        base = [refs["open_port"]]
        if name in CLEARTEXT or (service.protocol == "tcp" and service.port in CLEARTEXT.values() and not name):
            severity = Severity.HIGH if name == "telnet" or service.port == 23 else Severity.MEDIUM
            found.append(
                self._finding("001", f"Cleartext service exposed: {name or service.port}", service, severity, 0.9, base,
                              remediation="Use an encrypted alternative (SSH, SFTP, TLS) or restrict access.")
            )  # fmt: skip
        if name in EXPOSED:
            found.append(
                self._finding("002", f"Administrative or database service exposed: {name}", service, Severity.HIGH,
                              0.7, base, remediation="Restrict this port to management networks or a VPN.")
            )  # fmt: skip
        found += self._script_findings(service, refs)
        found += self._candidate_findings(service, refs, cands)
        found += self._old_version_finding(service, refs)
        return found

    def _script_findings(self, service: ServiceFinding, refs: dict[str, str]) -> list[DetFinding]:
        found: list[DetFinding] = []
        for script in service.scripts:
            ref = [refs[f"nse:{script.script_id}"]]
            sid, out = script.script_id, script.output
            if (
                (sid.endswith("-brute") and "valid credentials" in out.lower())
                or (sid == "ftp-anon" and "login allowed" in out.lower())
                or (sid == "http-default-accounts" and "credentials" in out.lower())
            ):
                found.append(self._finding("003", f"Default or anonymous access ({sid})", service, Severity.HIGH, 0.9, ref))
            elif _VULN_SCRIPT.search(sid):
                if _VULNERABLE.search(out):
                    severity = Severity.CRITICAL if sid in CRITICAL_SCRIPTS else Severity.HIGH
                    conf = 0.8
                elif _LIKELY.search(out):
                    severity, conf = Severity.MEDIUM, 0.5
                else:
                    continue
                cves = sorted(set(_CVE.findall(out)))
                found.append(self._finding("004", f"NSE reports vulnerable: {sid}", service, severity, conf, ref, cves=cves))
        return found

    def _candidate_findings(
        self, service: ServiceFinding, refs: dict[str, str], cands: list[CandidateCVE]
    ) -> list[DetFinding]:
        found: list[DetFinding] = []
        for cand in cands:
            ref = [refs["open_port"], refs[f"cve:{cand.cve_id}"]]
            if cand.kev:
                found.append(
                    self._finding("005", f"Possible known-exploited CVE: {cand.cve_id}", service, Severity.HIGH,
                                  cand.confidence, ref, cves=[cand.cve_id],
                                  description=f"Version-based candidate ({cand.match_basis}); backport risk {cand.backport_risk}.")
                )  # fmt: skip
            elif cand.epss is not None and cand.epss >= 0.5:
                found.append(
                    self._finding("006", f"Possible high-EPSS CVE: {cand.cve_id}", service, Severity.MEDIUM,
                                  cand.confidence, ref, cves=[cand.cve_id],
                                  description=f"Version-based candidate ({cand.match_basis}); backport risk {cand.backport_risk}.")
                )  # fmt: skip
        return found

    def _old_version_finding(self, service: ServiceFinding, refs: dict[str, str]) -> list[DetFinding]:
        product = (service.product or "").lower()
        match = _NUMERIC_VERSION.match(service.version or "")
        if not match or "service_version" not in refs:
            return []
        for keyword, minimum in OLD_VERSIONS.items():
            if keyword in product:
                try:
                    old = Version(match.group()) < Version(minimum)
                except InvalidVersion:
                    return []
                if old:
                    return [
                        self._finding("007", f"Old {service.product} version {service.version}", service, Severity.LOW,
                                      0.3, [refs["service_version"]],
                                      description="The banner version may be patched by the distribution.")
                    ]  # fmt: skip
        return []
