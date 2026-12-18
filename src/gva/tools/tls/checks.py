"""TLS rules: protocols, suites and certificate judged against a named Mozilla profile.

RFC 8996 protocol deprecation and the named vulnerabilities testssl.sh reports are checked too.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta

from pydantic import JsonValue

from gva.core.evidence import DeterministicReport, Severity
from gva.tools.tls.models import CertInfo, CipherEntry, TlsObservation
from gva.tools.tls.profiles import RFC_8996_PROTOCOLS, MozillaProfile
from gva.tools.web_report import ReportBuilder

WEAK_SUITE = re.compile(r"RC4|3DES|DES-CBC|DES_|EXP(ORT)?[-_]|NULL|ADH|AECDH|anon|MD5", re.I)
FORWARD_SECRET = re.compile(r"^(ECDHE|DHE|EDH|TLS_(ECDHE|DHE))", re.I)
CABF_MAX_DAYS = 398

# name -> (severity, CVE, short title)
VULNS = {
    "HEARTBLEED": (Severity.CRITICAL, "CVE-2014-0160", "Heartbleed"),
    "ROBOT": (Severity.HIGH, "CVE-2017-13099", "ROBOT (RSA padding oracle)"),
    "CCS_INJECTION": (Severity.HIGH, "CVE-2014-0224", "CCS injection"),
    "DROWN": (Severity.HIGH, "CVE-2016-0800", "DROWN (SSLv2 key recovery)"),
    "FREAK": (Severity.HIGH, "CVE-2015-0204", "FREAK (export RSA)"),
    "LOGJAM": (Severity.MEDIUM, "CVE-2015-4000", "Logjam (weak DH)"),
    "POODLE": (Severity.MEDIUM, "CVE-2014-3566", "POODLE (SSLv3)"),
    "SWEET32": (Severity.MEDIUM, "CVE-2016-2183", "Sweet32 (64-bit block ciphers)"),
    "CRIME": (Severity.MEDIUM, "CVE-2012-4929", "CRIME (TLS compression)"),
    "BEAST": (Severity.LOW, "CVE-2011-3389", "BEAST"),
    "BREACH": (Severity.LOW, "", "BREACH (HTTP compression)"),
    "LUCKY13": (Severity.LOW, "CVE-2013-0169", "Lucky13"),
    "INSECURE_RENEGOTIATION": (Severity.HIGH, "CVE-2009-3555", "Insecure renegotiation"),
    "CLIENT_RENEGOTIATION": (Severity.MEDIUM, "", "Client-initiated renegotiation"),
    "TICKETBLEED": (Severity.HIGH, "CVE-2016-9244", "Ticketbleed"),
    "RC4": (Severity.HIGH, "CVE-2013-2566", "RC4 suites accepted"),
}


class TlsChecker:
    """Turns a ``TlsObservation`` into facts and findings. Pure: the clock is passed in."""

    def __init__(self, profile: MozillaProfile, now: datetime) -> None:
        self.profile = profile
        self.now = now
        self.out = ReportBuilder("tls", "", "tls")

    def check(self, obs: TlsObservation, subject: str, host: str) -> DeterministicReport:
        self.out = ReportBuilder("tls", subject, f"tls:{obs.engine}")
        refs = {
            "profile": self.out.fact("tls.profile.name", "tls.profile", self.profile.name),
            "version": self.out.fact("tls.profile.version", "tls.profile", self.profile.version),
            "engine": self.out.fact("tls.engine", "tls.engine", {"engine": obs.engine, "version": obs.engine_version}),
        }
        self._protocols(obs, refs)
        self._suites(obs, refs)
        if obs.certificate:
            self._certificate(obs.certificate, host, refs)
        else:
            self.out.skip("certificate: no certificate details were available")
        self._stapling_and_hsts(obs, refs)
        self._vulnerabilities(obs, refs)
        if obs.engine == "builtin":
            self.out.finding(
                "TLS-ENGINE-LIMITED",
                "GVA",
                "Built-in TLS engine ran; some checks could not be performed",
                Severity.INFO,
                [refs["engine"]],
                description=f"{len(obs.skipped)} checks were skipped. A missing finding for them is not a pass.",
                remediation="Install testssl.sh (or use the gva container image) for the full audit.",
            )
        for skipped in obs.skipped:
            self.out.skip(skipped)
        return self.out.build()

    # ------------------------------------------------------------ protocols

    def _protocols(self, obs: TlsObservation, refs: dict[str, str | None]) -> None:
        profile = self.profile
        ids: dict[str, str | None] = {}
        for name, offered in obs.protocols.items():
            ids[name] = self.out.fact(f"tls.protocol.{name}", "tls.protocol", offered)
        rfc = {
            "SSLv2": ("TLS-PROTO-SSL2", Severity.CRITICAL, "SSLv2 is offered"),
            "SSLv3": ("TLS-PROTO-SSL3", Severity.HIGH, "SSLv3 is offered"),
            "TLSv1.0": ("TLS-PROTO-TLS10", Severity.HIGH, "TLS 1.0 is offered"),
            "TLSv1.1": ("TLS-PROTO-TLS11", Severity.HIGH, "TLS 1.1 is offered"),
        }
        for name in RFC_8996_PROTOCOLS:
            if obs.protocols.get(name) is True:
                rule, severity, title = rfc[name]
                note = (
                    " The old profile still lists it for compatibility, but RFC 8996 forbids it."
                    if (profile.name == "old" and name in profile.protocols)
                    else ""
                )
                self.out.finding(
                    rule,
                    "RFC 8996",
                    title,
                    severity,
                    [ids[name], refs["profile"]],
                    description="Deprecated protocol versions have known attacks and must not be used." + note,
                    remediation=f"Disable {name.replace('v', ' ', 1)} and offer only the protocols of the Mozilla "
                    f"{profile.name} profile {profile.version}.",
                    cwe="CWE-327",
                )
        has12, has13 = obs.protocols.get("TLSv1.2"), obs.protocols.get("TLSv1.3")
        if has12 is False and has13 is False:
            self.out.finding(
                "TLS-PROTO-NONE12",
                "RFC 9325",
                "Neither TLS 1.2 nor TLS 1.3 is offered",
                Severity.HIGH,
                [ids.get("TLSv1.2"), ids.get("TLSv1.3")],
                remediation="Enable TLS 1.2 and TLS 1.3 as RFC 9325 requires.",
            )
        if profile.expects_tls13 and has13 is False:
            self.out.finding(
                "TLS-PROTO-NO13",
                "RFC 9325",
                "TLS 1.3 is not offered",
                Severity.LOW,
                [ids.get("TLSv1.3"), refs["profile"], refs["version"]],
                description=f"The Mozilla {profile.name} profile {profile.version} expects TLS 1.3.",
                remediation="Enable TLS 1.3 alongside TLS 1.2.",
            )
        outside = [n for n, offered in obs.protocols.items() if offered is True and n not in profile.protocols]
        if outside:
            self.out.finding(
                "TLS-PROFILE-PROTO",
                f"Mozilla Server Side TLS {profile.version}",
                f"Protocols outside the {profile.name} profile are offered: {', '.join(outside)}",
                Severity.LOW,
                [*(ids[n] for n in outside), refs["profile"], refs["version"]],
                remediation=f"Offer only {', '.join(sorted(profile.protocols))} to match the {profile.name} profile.",
            )

    # --------------------------------------------------------------- suites

    def _suites(self, obs: TlsObservation, refs: dict[str, str | None]) -> None:
        profile = self.profile
        weak: list[str | None] = []
        nofs: list[str | None] = []
        for proto, entries in obs.ciphers.items():
            off_profile: list[str | None] = []
            for entry in entries[:100]:
                fid = self.out.fact(
                    f"tls.cipher.{proto}.{self.out.safe_id(entry.name, 50)}",
                    "tls.cipher",
                    {"name": entry.name[:80], "bits": entry.bits, "forward_secrecy": self._fs(entry)},
                )
                if WEAK_SUITE.search(entry.name):
                    weak.append(fid)
                if proto == "TLSv1.2" and self._fs(entry) is False:
                    nofs.append(fid)
                if proto in ("TLSv1.2", "TLSv1.3") and not profile.allows_suite(entry.name):
                    off_profile.append(fid)
            if off_profile:
                self.out.finding(
                    "TLS-PROFILE-SUITE",
                    f"Mozilla Server Side TLS {profile.version}",
                    f"{proto} suites outside the {profile.name} profile are accepted",
                    Severity.LOW,
                    [*off_profile, refs["profile"], refs["version"]],
                    description="Compatibility note: the old profile permits more suites if legacy clients matter.",
                    remediation=f"Restrict the suite list to the Mozilla {profile.name} profile {profile.version}.",
                )
        if weak:
            self.out.finding(
                "TLS-SUITE-WEAK",
                "RFC 9325",
                "Broken or export-grade suites are accepted",
                Severity.HIGH,
                weak,
                remediation="Remove RC4, DES, 3DES, export, NULL, anonymous and MD5-based suites.",
                cwe="CWE-327",
            )
        if nofs:
            self.out.finding(
                "TLS-SUITE-NOFS",
                "RFC 9325",
                "TLS 1.2 suites without forward secrecy are accepted",
                Severity.MEDIUM,
                nofs,
                remediation="Keep only ECDHE or DHE key exchange suites for TLS 1.2.",
            )
        if obs.server_cipher_order is False:
            self.out.finding(
                "TLS-ORDER",
                f"Mozilla Server Side TLS {profile.version}",
                "Server does not enforce its cipher order",
                Severity.LOW,
                [refs["profile"]],
                remediation="Let the server choose among the profile's suites.",
            )

    @staticmethod
    def _fs(entry: CipherEntry) -> bool | None:
        """Forward secrecy: trust the engine's answer when it says yes, otherwise read it from the suite name."""
        if entry.forward_secrecy:
            return True
        if entry.forward_secrecy is None and "-" not in entry.name:
            return None
        return bool(FORWARD_SECRET.match(entry.name))

    # ---------------------------------------------------------- certificate

    def _certificate(self, cert: CertInfo, host: str, refs: dict[str, str | None]) -> None:
        profile = self.profile
        # Typed as JSON lists up front: to a type checker a list[str] is not a list of JSON values.
        sans: list[JsonValue] = list(cert.sans[:200])
        issues: list[JsonValue] = list(cert.chain_issues[:10])
        ids: dict[str, str | None] = {
            "cn": self.out.fact("tls.cert.subject_cn", "tls.cert", cert.subject_cn),
            "sans": self.out.fact("tls.cert.sans", "tls.cert", sans),
            "issuer": self.out.fact("tls.cert.issuer", "tls.cert", cert.issuer),
            "key": self.out.fact("tls.cert.key", "tls.cert", {"type": cert.key_type, "bits": cert.key_bits}),
            "sig": self.out.fact("tls.cert.sig_alg", "tls.cert", cert.sig_alg),
            "after": self.out.fact("tls.cert.not_after", "tls.cert",
                cert.not_after.isoformat() if cert.not_after else None),
            "before": self.out.fact("tls.cert.not_before", "tls.cert",
                cert.not_before.isoformat() if cert.not_before else None),
            "chain": self.out.fact("tls.cert.chain", "tls.cert", {"trusted": cert.chain_trusted,
                "issues": issues}),
        }  # fmt: skip
        if cert.not_after:
            left = cert.not_after - self.now
            if left < timedelta(0):
                self.out.finding(
                    "TLS-CERT-EXPIRED",
                    "RFC 5280",
                    "Certificate has expired",
                    Severity.HIGH,
                    [ids["after"]],
                    remediation="Renew the certificate and deploy the full chain.",
                )
            elif left <= timedelta(days=7):
                self.out.finding(
                    "TLS-CERT-EXPIRES-SOON",
                    "RFC 5280",
                    "Certificate expires within 7 days",
                    Severity.HIGH,
                    [ids["after"]],
                    remediation="Renew the certificate now and automate renewal.",
                )
            elif left <= timedelta(days=30):
                self.out.finding(
                    "TLS-CERT-EXPIRES-SOON",
                    "RFC 5280",
                    "Certificate expires within 30 days",
                    Severity.MEDIUM,
                    [ids["after"]],
                    remediation="Renew the certificate and automate renewal.",
                )
        if cert.not_after and cert.not_before:
            days = (cert.not_after - cert.not_before).total_seconds() / 86400
            if days > CABF_MAX_DAYS:
                self.out.finding(
                    "TLS-CERT-LIFETIME",
                    "CA/Browser Forum Baseline Requirements",
                    f"Certificate is valid for {days:.0f} days, over the 398 day limit",
                    Severity.MEDIUM,
                    [ids["before"], ids["after"]],
                    remediation="Use certificates that last at most 398 days.",
                )
            elif days > profile.cert_max_days:
                self.out.finding(
                    "TLS-CERT-LIFETIME",
                    f"Mozilla Server Side TLS {profile.version}",
                    f"Certificate is valid for {days:.0f} days, longer than the {profile.name} profile's "
                    f"{profile.cert_max_days}",
                    Severity.LOW,
                    [ids["before"], ids["after"], refs["profile"]],
                    remediation=f"Shorten certificate validity to {profile.cert_max_days} days or less.",
                )
        match = cert.hostname_match if cert.hostname_match is not None else self.matches_host(host, cert)
        if match is False:
            self.out.finding(
                "TLS-CERT-HOSTNAME",
                "RFC 6125",
                "Certificate does not match the host name",
                Severity.HIGH,
                [ids["cn"], ids["sans"]],
                description=f"Checked against {host[:100]!r}.",
                remediation="Issue a certificate whose subject alternative names include the host name.",
            )
        if cert.chain_trusted is False:
            self.out.finding(
                "TLS-CERT-CHAIN",
                "RFC 5280",
                "Certificate chain is not trusted",
                Severity.HIGH,
                [ids["chain"]],
                description="; ".join(cert.chain_issues[:3])[:300],
                remediation="Serve the full chain from a trusted CA, including intermediates.",
            )
        elif cert.chain_trusted is None:
            self.out.skip("certificate chain trust was not checked")
        elif cert.chain_issues:
            self.out.finding(
                "TLS-CERT-CHAIN",
                "RFC 5280",
                "Certificate chain has problems",
                Severity.MEDIUM,
                [ids["chain"]],
                description="; ".join(cert.chain_issues[:3])[:300],
                remediation="Replace weakly signed chain certificates.",
            )
        self._key_and_signature(cert, ids, refs)

    def _key_and_signature(self, cert: CertInfo, ids: dict[str, str | None], refs: dict[str, str | None]) -> None:
        profile = self.profile
        kind = (cert.key_type or "").upper()
        if cert.key_bits is not None:
            low = (
                (kind == "RSA" and cert.key_bits < profile.min_rsa_bits)
                or (kind in {"EC", "ECDSA"} and cert.key_bits < profile.min_ec_bits)
                or kind == "DSA"
            )
            if low:
                self.out.finding(
                    "TLS-CERT-KEY",
                    f"Mozilla Server Side TLS {profile.version}",
                    f"{kind} key of {cert.key_bits} bits is below the {profile.name} profile minimum",
                    Severity.HIGH,
                    [ids["key"], refs["profile"]],
                    remediation=(
                        f"Use an RSA key of at least {profile.min_rsa_bits} bits or an EC key on P-256 or better."
                    ),
                    cwe="CWE-326",
                )
        sig = (cert.sig_alg or "").lower()
        if "md5" in sig or "sha1" in sig or "sha-1" in sig:
            self.out.finding(
                "TLS-CERT-SIG",
                "CA/Browser Forum Baseline Requirements",
                "Certificate uses an MD5 or SHA-1 signature",
                Severity.HIGH,
                [ids["sig"]],
                remediation="Reissue the certificate signed with SHA-256 or stronger.",
                cwe="CWE-328",
            )

    @staticmethod
    def matches_host(host: str, cert: CertInfo) -> bool:
        """RFC 6125 style match: SANs win over CN; a wildcard covers exactly one left-most label."""
        host = host.lower().rstrip(".")
        names = [n for n in cert.sans if n] or ([cert.subject_cn] if cert.subject_cn else [])
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        for raw in names:
            name = raw.lower().rstrip(".")
            if addr is not None:
                try:
                    if ipaddress.ip_address(name) == addr:
                        return True
                except ValueError:
                    pass
                continue
            if name == host:
                return True
            if name.startswith("*.") and name.count(".") >= 2 and "*" not in name[2:]:
                head, _, tail = host.partition(".")
                if head and tail == name[2:]:
                    return True
        return False

    # ------------------------------------------------------ stapling / HSTS

    def _stapling_and_hsts(self, obs: TlsObservation, refs: dict[str, str | None]) -> None:
        profile = self.profile
        if obs.ocsp_stapling is not None:
            fid = self.out.fact("tls.ocsp_stapling", "tls.ocsp", obs.ocsp_stapling)
            if profile.ocsp_stapling and obs.ocsp_stapling is False:
                self.out.finding(
                    "TLS-OCSP",
                    f"Mozilla Server Side TLS {profile.version}",
                    "OCSP stapling is not enabled",
                    Severity.LOW,
                    [fid, refs["profile"]],
                    remediation="Enable OCSP stapling.",
                )
        if obs.hsts_max_age is None:
            return
        fid = self.out.fact(
            "tls.hsts", "tls.hsts",
            {"max_age": obs.hsts_max_age, "include_subdomains": obs.hsts_include_subdomains,
                "preload": obs.hsts_preload},
        )  # fmt: skip
        if obs.hsts_max_age == 0:
            self.out.finding(
                "TLS-HSTS-MISSING",
                "RFC 6797",
                "Strict-Transport-Security is not sent",
                Severity.MEDIUM,
                [fid],
                remediation="Send Strict-Transport-Security with a long max-age on every HTTPS response.",
            )
        elif obs.hsts_max_age < profile.hsts_min_age:
            self.out.finding(
                "TLS-HSTS-WEAK",
                f"Mozilla Server Side TLS {profile.version}",
                f"HSTS max-age {obs.hsts_max_age} is below the profile's {profile.hsts_min_age}",
                Severity.LOW,
                [fid, refs["profile"]],
                remediation=f"Raise max-age to at least {profile.hsts_min_age} seconds.",
            )

    # ------------------------------------------------------ named vulns

    def _vulnerabilities(self, obs: TlsObservation, refs: dict[str, str | None]) -> None:
        for name, result in obs.vulnerabilities.items():
            fid = self.out.fact(
                f"tls.vuln.{name}", "tls.vuln", {"vulnerable": result.vulnerable, "detail": result.detail[:200]}
            )
            if result.vulnerable is not True:
                continue
            severity, cve, title = VULNS.get(name, (Severity.MEDIUM, "", name.title()))
            self.out.finding(
                f"TLS-VULN-{name}",
                "testssl.sh" if obs.engine == "testssl" else "GVA",
                f"Server reported vulnerable to {title}",
                severity,
                [fid],
                description=result.detail[:300],
                remediation="Patch the TLS library and disable the affected protocol or suite features.",
                cves=[cve] if cve else [],
            )
