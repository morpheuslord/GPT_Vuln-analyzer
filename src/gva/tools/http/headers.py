"""Response header audit in the style of the MDN HTTP Observatory and the OWASP Secure Headers list."""

from __future__ import annotations

from gva.core.evidence import Severity
from gva.intel.standards import Standards
from gva.tools.http.models import HttpResponseRecord
from gva.tools.web_report import ReportBuilder

HSTS_MIN = 15_552_000  # six months
HSTS_PRELOAD_MIN = 31_536_000
WEAK_REFERRER = {"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"}
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy",
)  # fmt: skip
DISCLOSING = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


class HeaderAuditor:
    """Checks the security headers of one response. Findings depend on the response type (html, json, other)."""

    def __init__(self, out: ReportBuilder, standards: Standards) -> None:
        self.out = out
        self.standards = standards

    def audit(self, resp: HttpResponseRecord, csp_directives: set[str]) -> dict[str, str]:
        """Add facts and findings. Returns span text (header values worth quarantining) keyed by fact ID."""
        kind = resp.kind
        https = resp.url.lower().startswith("https://")
        untrusted = self._facts(resp)
        self.out.fact(
            "http.response",
            "http.response",
            {"status": resp.status, "kind": kind, "https": https, "url": resp.url[:300]},
        )
        severity = {"html": Severity.MEDIUM, "json": Severity.LOW, "other": Severity.INFO}[kind]
        low = {"html": Severity.LOW, "json": Severity.LOW, "other": Severity.INFO}[kind]
        self._hsts(resp, https, severity)
        if not csp_directives:
            self.out.finding(
                "HTTP-CSP-MISSING",
                "OWASP Secure Headers",
                "No Content-Security-Policy",
                severity,
                [self._ref("content-security-policy"), "http.response"],
                description=f"Response type: {kind}. A CSP limits what injected script can do.",
                remediation=(
                    "Send a Content-Security-Policy with nonce-based script-src, object-src 'none' and base-uri 'none'."
                ),
            )
        xcto = resp.first("x-content-type-options")
        if xcto is None or xcto.strip().lower() != "nosniff":
            self.out.finding(
                "HTTP-XCTO",
                "OWASP Secure Headers",
                "X-Content-Type-Options: nosniff is not set",
                low,
                [self._ref("x-content-type-options"), "http.response"],
                remediation="Send X-Content-Type-Options: nosniff.",
            )
        if kind == "html" and "frame-ancestors" not in csp_directives:
            xfo = (resp.first("x-frame-options") or "").strip().lower()
            if xfo not in {"deny", "sameorigin"}:
                self.out.finding(
                    "HTTP-FRAME-MISSING",
                    "OWASP Secure Headers",
                    "Page can be framed by other sites",
                    Severity.LOW,
                    [self._ref("x-frame-options"), "http.response"],
                    remediation="Send a CSP frame-ancestors directive, or X-Frame-Options DENY or SAMEORIGIN.",
                    cwe="CWE-1021",
                )
        self._referrer(resp, low, kind)
        if kind == "html":
            if resp.first("permissions-policy") is None:
                self.out.finding(
                    "HTTP-PERMISSIONS-MISSING",
                    "OWASP Secure Headers",
                    "No Permissions-Policy",
                    Severity.INFO,
                    ["http.response"],
                    remediation="Send a Permissions-Policy that disables unused browser features.",
                )
            if not any(resp.first(h) for h in ("cross-origin-opener-policy", "cross-origin-resource-policy")):
                self.out.finding(
                    "HTTP-ISOLATION-MISSING",
                    "OWASP Secure Headers",
                    "No cross-origin isolation headers",
                    Severity.INFO,
                    ["http.response"],
                    remediation="Consider Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy.",
                )
        self._cache(resp)
        self._deprecated(resp)
        self._disclosure(resp)
        self._conflicts(resp)
        return untrusted

    # ---------------------------------------------------------------- facts

    def _facts(self, resp: HttpResponseRecord) -> dict[str, str]:
        """Allow-listed header names become facts; any other name never appears under its own name."""
        untrusted: dict[str, str] = {}
        unknown: list[str] = []
        seen: set[str] = set()
        for name, _ in resp.headers:
            if name == "set-cookie" or name in seen:
                continue
            seen.add(name)
            if self.standards.known_header(name):
                values = resp.header_values(name)
                fid = self.out.fact(
                    f"http.header.{name}",
                    "http.header",
                    values[0][:500] if len(values) == 1 else [v[:500] for v in values[:5]],
                )
                if fid and name in DISCLOSING:
                    untrusted[fid] = values[0]
            else:
                unknown.append(f"{name[:60]}: {resp.first(name) or ''}"[:200])
        if unknown:
            fid = self.out.fact("http.unknown_headers", "http.header", len(unknown))
            if fid:
                untrusted[fid] = "\n".join(unknown[:50])
        return untrusted

    def _ref(self, name: str) -> str | None:
        fid = f"http.header.{name}"
        return fid if self.out.has_fact(fid) else None

    # ---------------------------------------------------------------- rules

    def _hsts(self, resp: HttpResponseRecord, https: bool, severity: Severity) -> None:
        values = resp.header_values("strict-transport-security")
        ref = self._ref("strict-transport-security")
        if not https:
            if values:
                self.out.finding(
                    "HTTP-HSTS-OVER-HTTP",
                    "RFC 6797 8.1",
                    "HSTS sent over plain HTTP is ignored",
                    Severity.INFO,
                    [ref],
                    remediation="Send Strict-Transport-Security only on HTTPS responses and redirect HTTP to HTTPS.",
                )
            return
        if not values:
            self.out.finding(
                "HTTP-HSTS-MISSING",
                "RFC 6797",
                "No Strict-Transport-Security",
                severity,
                ["http.response"],
                remediation="Send Strict-Transport-Security with max-age of at least one year and includeSubDomains.",
            )
            return
        if len(values) > 1:
            self.out.finding(
                "HTTP-HSTS-DUPLICATE",
                "RFC 6797 8.1",
                "Strict-Transport-Security is sent more than once",
                Severity.LOW,
                [ref],
                remediation="Send exactly one Strict-Transport-Security header.",
            )
        max_age, include, preload = self.parse_hsts(values[0])
        if max_age is None:
            self.out.finding(
                "HTTP-HSTS-INVALID",
                "RFC 6797 6.1",
                "Strict-Transport-Security has no valid max-age",
                Severity.MEDIUM,
                [ref],
                remediation="Send max-age as a non-negative integer number of seconds.",
            )
            return
        if max_age < HSTS_MIN:
            self.out.finding(
                "HTTP-HSTS-WEAK",
                "OWASP Secure Headers",
                f"HSTS max-age {max_age} is under six months",
                Severity.LOW,
                [ref],
                remediation="Raise max-age to at least 31536000 seconds.",
            )
        if preload and (not include or max_age < HSTS_PRELOAD_MIN):
            self.out.finding(
                "HTTP-HSTS-PRELOAD-INVALID",
                "hstspreload.org",
                "preload needs includeSubDomains and a one year max-age",
                Severity.LOW,
                [ref],
                remediation="Add includeSubDomains and raise max-age to 31536000 before preloading.",
            )

    @staticmethod
    def parse_hsts(value: str) -> tuple[int | None, bool, bool]:
        """(max-age, includeSubDomains, preload). The first max-age wins; junk values give None."""
        max_age: int | None = None
        include = preload = False
        for part in value[:1000].split(";"):
            directive = part.strip().lower()
            if directive.startswith("max-age="):
                digits = directive.split("=", 1)[1].strip().strip('"')
                if max_age is None and digits.isdigit() and len(digits) < 12:
                    max_age = int(digits)
            elif directive == "includesubdomains":
                include = True
            elif directive == "preload":
                preload = True
        return max_age, include, preload

    def _referrer(self, resp: HttpResponseRecord, low: Severity, kind: str) -> None:
        value = (resp.first("referrer-policy") or "").strip().lower()
        if not value:
            self.out.finding(
                "HTTP-REFERRER-MISSING",
                "OWASP Secure Headers",
                "No Referrer-Policy",
                low if kind == "html" else Severity.INFO,
                ["http.response"],
                remediation="Send Referrer-Policy: strict-origin-when-cross-origin or stricter.",
            )
        elif value.split(",")[-1].strip() in WEAK_REFERRER:
            self.out.finding(
                "HTTP-REFERRER-WEAK",
                "OWASP Secure Headers",
                "Referrer-Policy leaks full URLs",
                Severity.LOW,
                [self._ref("referrer-policy")],
                remediation="Switch to strict-origin-when-cross-origin or stricter.",
            )

    def _cache(self, resp: HttpResponseRecord) -> None:
        if resp.set_cookies:
            control = (resp.first("cache-control") or "").lower()
            if not any(token in control for token in ("no-store", "private")):
                self.out.finding(
                    "HTTP-CACHE-SENSITIVE",
                    "OWASP Secure Headers",
                    "Response that sets a cookie may be cached",
                    Severity.LOW,
                    [self._ref("cache-control"), "http.response"],
                    remediation="Send Cache-Control: no-store or private on responses that set cookies.",
                )

    def _deprecated(self, resp: HttpResponseRecord) -> None:
        xss = resp.first("x-xss-protection")
        if xss is not None:
            enabled = xss.strip().startswith("1")
            self.out.finding(
                "HTTP-XXSS-DEPRECATED",
                "OWASP Secure Headers",
                "X-XSS-Protection is deprecated",
                Severity.LOW if enabled else Severity.INFO,
                [self._ref("x-xss-protection")],
                description="The browser XSS filter is removed and could itself introduce flaws.",
                remediation="Remove X-XSS-Protection (or send 0) and rely on a Content-Security-Policy.",
            )
        for name, rule, severity in (
            ("expect-ct", "HTTP-EXPECT-CT-DEPRECATED", Severity.INFO),
            ("public-key-pins", "HTTP-HPKP-DEPRECATED", Severity.MEDIUM),
            ("public-key-pins-report-only", "HTTP-HPKP-DEPRECATED", Severity.LOW),
            ("feature-policy", "HTTP-FEATURE-POLICY-DEPRECATED", Severity.INFO),
        ):
            if resp.first(name) is not None:
                self.out.finding(
                    rule,
                    "OWASP Secure Headers",
                    f"{name} is deprecated",
                    severity,
                    [self._ref(name)],
                    remediation=f"Remove the {name} header.",
                )

    def _disclosure(self, resp: HttpResponseRecord) -> None:
        for name in DISCLOSING:
            value = resp.first(name)
            if value is not None:
                versioned = any(c.isdigit() for c in value)
                self.out.finding(
                    "HTTP-DISCLOSURE",
                    "OWASP Secure Headers",
                    f"{name} reveals server software",
                    Severity.LOW if versioned else Severity.INFO,
                    [self._ref(name)],
                    remediation=f"Remove the {name} header or strip version details.",
                )

    def _conflicts(self, resp: HttpResponseRecord) -> None:
        for name in SECURITY_HEADERS:
            values = {v.strip().lower() for v in resp.header_values(name)}
            if len(values) > 1 and name != "content-security-policy":
                self.out.finding(
                    "HTTP-HEADER-CONFLICT",
                    "RFC 9110 5.3",
                    f"{name} is sent with conflicting values",
                    Severity.LOW,
                    [self._ref(name)],
                    remediation=f"Send {name} once with a single value.",
                )
