"""Puts the header, cookie, CSP and CORS auditors together into one deterministic report."""

from __future__ import annotations

from datetime import datetime

from gva.core.evidence import DeterministicReport, Severity
from gva.intel.standards import Standards
from gva.tools.http.cookies import CookieAuditor
from gva.tools.http.cors import CorsEvaluator, CorsResult
from gva.tools.http.csp import CspAnalyser, JsonpCatalog
from gva.tools.http.headers import HeaderAuditor
from gva.tools.http.models import HttpResponseRecord
from gva.tools.web_report import ReportBuilder

BODY_SPAN = 4_096


class HttpChecker:
    """Runs every HTTP rule over the recorded responses. Pure: nothing here touches the network or the clock."""

    def __init__(self, now: datetime, standards: Standards, check_hosts: bool = True) -> None:
        self.now = now
        self.standards = standards
        self.check_hosts = check_hosts

    def check(
        self, url: str, primary: HttpResponseRecord, second: HttpResponseRecord | None, cors: CorsResult | None
    ) -> DeterministicReport:
        out = ReportBuilder("http", url, "http")
        https = primary.url.lower().startswith("https://")
        csp = CspAnalyser(out, JsonpCatalog(), self.check_hosts)
        directives = csp.analyse(
            primary.header_values("content-security-policy"),
            primary.header_values("content-security-policy-report-only"),
            self._nonces(second),
            html=primary.kind == "html",
        )
        HeaderAuditor(out, self.standards).audit(primary, directives)
        CookieAuditor(out, self.now).audit(primary.set_cookies, https)
        if primary.blocked_redirect:
            out.finding(
                "HTTP-REDIRECT-OUT-OF-SCOPE",
                "GVA",
                "A redirect leaves the allowed scope and was not followed",
                Severity.INFO,
                [out.fact("http.redirect.blocked", "http.redirect", primary.blocked_redirect[:300])],
                remediation="Add the redirect target to the scope file if it should be audited too.",
            )
        if primary.status >= 400:
            out.warn(f"the page answered with status {primary.status}; headers were still audited")
        if primary.body_excerpt:
            out.fact(
                "http.body", "http.body", {"length": len(primary.body_excerpt), "truncated": primary.body_truncated}
            )
        if cors is not None:
            CorsEvaluator(out).evaluate(cors)
        else:
            out.skip("CORS probes were not run")
        return out.build()

    @staticmethod
    def _nonces(second: HttpResponseRecord | None) -> set[str]:
        if second is None:
            return set()
        nonces: set[str] = set()
        for header in second.header_values("content-security-policy"):
            for sources in CspAnalyser.parse(header.split(",")[0]).values():
                nonces |= {s[7:-1] for s in sources if s.lower().startswith("'nonce-") and s.endswith("'")}
        return nonces
