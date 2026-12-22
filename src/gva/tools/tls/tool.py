"""The ``tls`` tool: testssl.sh when installed, the built-in prober otherwise, judged against a named profile."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.findings import Claim, VerificationStatus
from gva.core.progress import ProgressReporter, heartbeat, progress_of
from gva.core.run import RunContext
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.errors import ToolUnavailable
from gva.llm.quarantine import Quarantine
from gva.scope import SafetyTier
from gva.tools.tls.builtin import BuiltinProber
from gva.tools.tls.checks import TlsChecker
from gva.tools.tls.coverage import TlsCoverage
from gva.tools.tls.evidence import INSTRUCTIONS, TlsEvidenceBuilder
from gva.tools.tls.models import TlsInput, TlsObservation
from gva.tools.tls.profiles import ProfileCatalog
from gva.tools.tls.testssl import INSTALL_HINT, TestsslError, TestsslParser, TestsslRunner

# Cipher suite names in either spelling: IANA (TLS_ECDHE_RSA_WITH_...) or OpenSSL (ECDHE-RSA-AES128-GCM-SHA256).
SUITE_NAME = re.compile(r"\bTLS_[A-Z0-9_]{6,}\b|\b[A-Z0-9]+(?:-[A-Z0-9]+){2,}\b")
# A real suite name names a cipher or MAC; this keeps identifiers such as CVE-2014-0160 out.
SUITE_PART = re.compile(r"AES|CHACHA20|3DES|DES|RC4|NULL|CAMELLIA|ARIA|SEED|IDEA|GCM|CBC|SHA|MD5|POLY1305")
NOT_SUITES = ("TLS-", "CVE-", "CWE-", "RFC-", "CAPEC-")


class TlsTool(Tool[TlsInput]):
    """Audits protocols, suites, certificate and named vulnerabilities against a named Mozilla profile."""

    spec = ToolSpec(
        name="tls",
        summary="Audit a TLS endpoint (protocols, suites, certificate chain, named vulnerabilities) "
        "against a named Mozilla Server Side TLS profile.",
        tier=SafetyTier.SAFE_ACTIVE,
        input_model=TlsInput,
    )

    async def collect(self, inputs: TlsInput, ctx: RunContext) -> RawObservation:
        host, port = inputs.host, inputs.port
        bracketed = f"[{host}]" if ":" in host else host
        ctx.guard.check_target(f"https://{bracketed}:{port}/")
        ctx.guard.check_port(port)
        progress = progress_of(ctx)
        if not self._is_ip(host):
            await progress.stage(f"tls: resolving {host}", host=host)
        ips = [host] if self._is_ip(host) else await ctx.resolve(host)
        obs, reason = await self._scan(inputs, host, port, ips, progress=progress)
        offered = [name for name, on in obs.protocols.items() if on]
        await progress.stage(
            f"tls: {bracketed}:{port} scanned with {obs.engine}, offers {', '.join(offered) or 'no protocol'}",
            engine=obs.engine,
            protocols=offered,
        )
        untrusted: dict[str, str] = {}
        if obs.certificate:
            # Certificate names are chosen by whoever runs the server. Keys follow the span convention:
            # each one is the ID of the fact that carries the text.
            cert = obs.certificate
            sans = "\n".join(cert.sans[:200])
            named = (
                ("tls.cert.subject_cn", cert.subject_cn),
                ("tls.cert.issuer", cert.issuer),
                ("tls.cert.sans", sans),
            )
            for fact_id, text in named:
                if text:
                    untrusted[fact_id] = text
        data: dict[str, Any] = {
            "observation": obs.model_dump(mode="json"), "profile": inputs.profile, "host": host, "port": port,
            "fallback_reason": reason, "addresses": list(ips)[:10],
        }  # fmt: skip
        return RawObservation(
            tool="tls",
            subject=f"{bracketed}:{port}",
            data=data,
            untrusted_strings=untrusted,
            collected_at=datetime.now(UTC),
        )

    async def _scan(
        self,
        inputs: TlsInput,
        host: str,
        port: int,
        ips: list[str],
        *,
        progress: ProgressReporter | None = None,
    ) -> tuple[TlsObservation, str | None]:
        """Pick the engine. ``auto`` falls back to the built-in prober and records why."""
        progress = progress or ProgressReporter(None, "")
        runner = TestsslRunner(inputs.testssl_path)
        located = runner.locate()
        if inputs.engine == "testssl" and located is None:
            raise ToolUnavailable(f"testssl.sh was requested but is not installed: {INSTALL_HINT}.", INSTALL_HINT)
        reason: str | None = None
        if inputs.engine != "builtin":
            if located is not None:
                target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                await progress.stage(
                    f"tls: running testssl.sh on {target} (up to {inputs.testssl_timeout}s)",
                    engine="testssl",
                    starttls=inputs.starttls,
                )
                scan = progress.task("testssl.sh", total=1, unit="scans")
                try:
                    async with scan, heartbeat(scan):
                        entries = await runner.run(
                            host, port, inputs.testssl_timeout, inputs.starttls, ips[0] if ips else None
                        )
                        await scan.advance(item=target)
                    return TestsslParser().parse(entries), None
                except TestsslError as exc:
                    if inputs.engine == "testssl":
                        raise
                    reason = f"testssl.sh failed ({exc}); the built-in engine was used"
                    await progress.warning(f"tls: {reason}")
            else:
                reason = "testssl.sh is not installed; the built-in engine was used"
                await progress.stage(f"tls: {reason}")
        if inputs.starttls:
            raise ToolUnavailable(f"STARTTLS scans need testssl.sh: {INSTALL_HINT}.", INSTALL_HINT)
        prober = BuiltinProber(
            ProfileCatalog.get(inputs.profile), inputs.timeout, legacy_protocols=inputs.legacy_protocols
        )
        return await prober.probe(host, port, ips, progress=progress), reason

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        obs = TlsObservation.model_validate(raw.data["observation"])
        profile = ProfileCatalog.get(raw.data["profile"])
        report = TlsChecker(profile, raw.collected_at).check(obs, raw.subject, raw.data["host"])
        if raw.data.get("fallback_reason"):
            report.warnings.append(raw.data["fallback_reason"])
        report.coverage = TlsCoverage().build(
            obs, raw.subject, profile.name, raw.data.get("addresses"), now=raw.collected_at
        )
        return report

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        return TlsEvidenceBuilder(quarantine).build(report, raw)

    def instructions(self) -> str:
        return INSTRUCTIONS

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """Refute claims that cite unknown facts or push a suite outside the compared profile."""
        known = {fact.fact_id for fact in report.facts}
        if any(ref not in known for ref in claim.evidence_refs):
            return VerificationStatus.REFUTED
        obs = TlsObservation.model_validate(raw.data["observation"])
        profile = ProfileCatalog.get(raw.data["profile"])
        seen = {entry.name for entries in obs.ciphers.values() for entry in entries}
        for name in SUITE_NAME.findall(f"{claim.title} {claim.remediation} {claim.reasoning}"):
            if name.startswith(NOT_SUITES) or not SUITE_PART.search(name):
                continue
            if name not in seen and not profile.allows_suite(name):
                return VerificationStatus.REFUTED
        fired = {finding.rule_id for finding in report.findings}
        cited = re.findall(r"\bTLS-[A-Z0-9-]+\b", claim.title)
        if cited and claim.evidence_refs:
            return VerificationStatus.VERIFIED if all(rule in fired for rule in cited) else VerificationStatus.REFUTED
        return None
