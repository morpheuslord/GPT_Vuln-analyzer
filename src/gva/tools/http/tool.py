"""The ``http`` tool: headers, cookies, CSP and CORS audit with safe methods only."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Severity
from gva.core.findings import Claim, VerificationStatus
from gva.core.progress import ProgressReporter, progress_of
from gva.core.run import RunContext
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.intel.standards import Standards
from gva.llm.quarantine import Quarantine
from gva.scope import SafetyTier
from gva.tools.http.checks import BODY_SPAN, HttpChecker
from gva.tools.http.cors import CorsProber, CorsResult
from gva.tools.http.coverage import HttpCoverage
from gva.tools.http.evidence import INSTRUCTIONS, HttpEvidenceBuilder
from gva.tools.http.fetcher import FetchError, SafeFetcher
from gva.tools.http.models import HttpInput, HttpResponseRecord
from gva.tools.web_report import ReportBuilder

HEADER_NAME = re.compile(
    r"\b(?:X-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*"
    r"|[A-Z][A-Za-z]+(?:-[A-Z][A-Za-z]+)*-(?:Policy|Options|Security|Pins|Control|Protection))\b"
)


class HttpTool(Tool[HttpInput]):
    """Audits one URL's response headers, cookies and CSP, and probes its CORS policy."""

    spec = ToolSpec(
        name="http",
        summary="Audit an HTTP(S) endpoint: security headers, cookies, CSP (with bypass modelling) and CORS probes.",
        tier=SafetyTier.SAFE_ACTIVE,
        input_model=HttpInput,
    )

    def __init__(self, standards: Standards | None = None) -> None:
        self._standards = standards

    @property
    def standards(self) -> Standards:
        if self._standards is None:
            self._standards = Standards.load()
        return self._standards

    async def collect(self, inputs: HttpInput, ctx: RunContext) -> RawObservation:
        url = str(inputs.url)
        ctx.guard.check_target(url)
        fetcher = SafeFetcher(
            ctx,
            timeout=inputs.timeout,
            max_body=inputs.max_body_bytes,
            max_redirects=inputs.follow_redirects,
            rps=self._rate(ctx),
        )
        data: dict[str, Any] = {"url": url, "check_hosts": inputs.check_jsonp_hosts, "error": None}
        untrusted: dict[str, str] = {}
        progress = progress_of(ctx)
        shown = self.display_url(url)
        await progress.stage(f"http: fetching {shown}", url=shown)
        try:
            primary = await fetcher.fetch("GET", url)
        except FetchError as exc:
            data["error"] = str(exc)
            await progress.warning(f"http: {shown} could not be fetched ({type(exc.__cause__ or exc).__name__})")
            return self._observation(url, data, untrusted)
        await progress.stage(
            f"http: {shown} answered {primary.status} after {len(primary.redirect_chain)} redirect(s)",
            status=primary.status,
            redirects=len(primary.redirect_chain),
        )
        data["primary"] = primary.model_dump()
        if primary.body_excerpt:
            untrusted["http.body"] = primary.body_excerpt[:BODY_SPAN]
        data["second"] = await self._second(fetcher, url, primary, progress)
        data["cors"] = None
        if inputs.cors_probes:
            cors = await CorsProber(fetcher).probe(url, inputs.extra_origins, progress=progress)
            data["cors"] = cors.model_dump()
        return self._observation(url, data, untrusted)

    @staticmethod
    def display_url(url: str) -> str:
        """The URL as shown in progress: scheme, host and path only, so a query-string token never shows."""
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit("@", 1)[-1]  # never show user:password@
        return f"{parts.scheme}://{netloc}{parts.path or '/'}"

    @staticmethod
    def _rate(ctx: RunContext) -> float:
        """Requests per second allowed by the scope's limits."""
        return float(ctx.guard.limits.requests_per_second)

    @staticmethod
    async def _second(
        fetcher: SafeFetcher, url: str, primary: HttpResponseRecord, progress: ProgressReporter | None = None
    ) -> dict[str, Any] | None:
        """A second GET only when the policy uses nonces, to detect a nonce that never changes."""
        if not any("nonce-" in value.lower() for value in primary.header_values("content-security-policy")):
            return None
        progress = progress or ProgressReporter(None, "")
        await progress.stage("http: second GET to check whether the CSP nonce changes")
        try:
            return (await fetcher.fetch("GET", url)).model_dump()
        except FetchError as exc:
            await progress.warning(f"http: the second GET failed ({type(exc.__cause__ or exc).__name__})")
            return None

    @staticmethod
    def _observation(url: str, data: dict[str, Any], untrusted: dict[str, str]) -> RawObservation:
        return RawObservation(
            tool="http", subject=url, data=data, untrusted_strings=untrusted, collected_at=datetime.now(UTC)
        )

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        data = raw.data
        if data.get("error"):
            out = ReportBuilder("http", raw.subject, "http")
            fid = out.fact("http.fetch_error", "http.fetch", str(data["error"])[:300])
            out.warn("the URL could not be fetched; no HTTP checks were run")
            out.finding(
                "HTTP-FETCH-FAILED",
                "GVA",
                "The URL could not be fetched",
                Severity.INFO,
                [fid],
                remediation="Check that the URL is reachable from this machine and that TLS validates.",
            )
            out.cover(HttpCoverage().build(data))
            return out.build()
        primary = HttpResponseRecord.model_validate(data["primary"])
        second = HttpResponseRecord.model_validate(data["second"]) if data.get("second") else None
        cors = CorsResult.model_validate(data["cors"]) if data.get("cors") else None
        report = HttpChecker(raw.collected_at, self.standards, data.get("check_hosts", True)).check(
            raw.subject, primary, second, cors
        )
        report.coverage = HttpCoverage().build(data)
        return report

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        return HttpEvidenceBuilder(quarantine).build(report, raw)

    def instructions(self) -> str:
        return INSTRUCTIONS

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """CORS 'exploitable' needs the probe fact, header names need the allow-list and the observed headers."""
        known = {fact.fact_id for fact in report.facts}
        if any(ref not in known for ref in claim.evidence_refs):
            return VerificationStatus.REFUTED
        text = f"{claim.title} {claim.reasoning} {claim.remediation}"
        if "exploitable" in text.lower() and "cors" in text.lower():
            probe = next((f for f in report.facts if f.fact_id == "cors.exploitable_by_probe"), None)
            shown = probe is not None and probe.value is True
            return VerificationStatus.VERIFIED if shown else VerificationStatus.REFUTED
        for name in HEADER_NAME.findall(text):
            if not self.standards.known_header(name):
                return VerificationStatus.REFUTED
        return None
