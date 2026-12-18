"""Set-Cookie audit following RFC 6265bis, including the __Host- and __Secure- prefix rules."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime

from gva.core.evidence import Severity
from gva.tools.web_report import ReportBuilder

SESSIONISH = re.compile(r"sess|sid|auth|token|jwt|login", re.I)
JWT_SHAPE = re.compile(r"^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
MAX_COOKIES = 20
LONG_LIVED = timedelta(days=30)


class CookieAuditor:
    """Checks each Set-Cookie line. The cookie value is never stored; only its length and shape."""

    def __init__(self, out: ReportBuilder, now: datetime) -> None:
        self.out = out
        self.now = now

    def audit(self, lines: list[str], https: bool) -> dict[str, str]:
        """Add facts and findings; returns cookie names (attacker text) as spans keyed by fact ID."""
        untrusted: dict[str, str] = {}
        if len(lines) > MAX_COOKIES:
            self.out.warn(f"{len(lines)} cookies were set; only the first {MAX_COOKIES} were audited")
        for index, line in enumerate(lines[:MAX_COOKIES]):
            name, value, attrs = self._parse(line)
            fid = f"http.cookie.{index}"
            session = bool(SESSIONISH.search(name))
            secure, httponly = "secure" in attrs, "httponly" in attrs
            samesite = (attrs.get("samesite") or "").lower() or None
            prefix = next((p for p in ("__host-", "__secure-") if name.lower().startswith(p)), None)
            self.out.fact(
                fid, "http.cookie",
                {"value_length": len(value), "secure": secure, "httponly": httponly, "samesite": samesite,
                 "domain_set": "domain" in attrs, "path": attrs.get("path"), "prefix": prefix, "session_like": session,
                 "looks_like_jwt": bool(JWT_SHAPE.match(value)), "name_missing": not name},
            )  # fmt: skip
            untrusted[f"{fid}.name"] = name[:100]
            self.out.fact(f"{fid}.name", "http.cookie", name[:100])
            self._rules(fid, name, attrs, https, session, secure, httponly, samesite, prefix, value)
        return untrusted

    @staticmethod
    def _parse(line: str) -> tuple[str, str, dict[str, str | None]]:
        head, *rest = line.split(";")
        name, sep, value = head.partition("=")
        attrs: dict[str, str | None] = {}
        for part in rest:
            key, _, val = part.partition("=")
            key = key.strip().lower()
            if key and key not in attrs:  # the first occurrence wins
                attrs[key] = val.strip() or None
        return (name.strip(), value.strip(), attrs) if sep else ("", head.strip(), attrs)

    def _rules(
        self, fid: str, name: str, attrs: dict[str, str | None], https: bool, session: bool, secure: bool,
        httponly: bool, samesite: str | None, prefix: str | None, value: str,
    ) -> None:  # fmt: skip
        high = Severity.MEDIUM if session else Severity.LOW
        label = "session-like cookie" if session else "cookie"
        refs = [fid]
        if not name:
            self.out.finding(
                "HTTP-COOKIE-MALFORMED",
                "RFC 6265bis 5.2",
                "Set-Cookie has no name",
                Severity.LOW,
                refs,
                remediation="Send cookies as name=value pairs with a non-empty name.",
            )
        if https and not secure:
            self.out.finding(
                "HTTP-COOKIE-SECURE",
                "RFC 6265bis 4.1.2.5",
                f"{label} lacks the Secure flag".capitalize(),
                high,
                refs,
                remediation="Add the Secure attribute so the cookie is only sent over HTTPS.",
                cwe="CWE-614",
            )
        if not httponly:
            self.out.finding(
                "HTTP-COOKIE-HTTPONLY",
                "RFC 6265bis 4.1.2.6",
                f"{label} lacks the HttpOnly flag".capitalize(),
                high,
                refs,
                remediation="Add the HttpOnly attribute so scripts cannot read the cookie.",
                cwe="CWE-1004",
            )
        if samesite is None:
            self.out.finding(
                "HTTP-COOKIE-SAMESITE",
                "RFC 6265bis 4.1.2.7",
                f"{label} has no SameSite attribute".capitalize(),
                Severity.LOW,
                refs,
                remediation="Add SameSite=Lax, or Strict where the flow allows it.",
                cwe="CWE-1275",
            )
        elif samesite == "none" and not secure:
            self.out.finding(
                "HTTP-COOKIE-SAMESITE-NONE",
                "RFC 6265bis 4.1.2.7",
                "SameSite=None without Secure",
                Severity.MEDIUM,
                refs,
                remediation="Add Secure to SameSite=None cookies, or use SameSite=Lax.",
            )
        if prefix == "__secure-" and not secure:
            self.out.finding(
                "HTTP-COOKIE-PREFIX",
                "RFC 6265bis 4.1.3",
                "__Secure- cookie without the Secure flag",
                Severity.MEDIUM,
                refs,
                remediation="Add Secure, or drop the __Secure- prefix.",
            )
        if prefix == "__host-" and not (secure and "domain" not in attrs and attrs.get("path") == "/"):
            self.out.finding(
                "HTTP-COOKIE-PREFIX",
                "RFC 6265bis 4.1.3",
                "__Host- cookie breaks the prefix rules",
                Severity.MEDIUM,
                refs,
                remediation="__Host- cookies need Secure, Path=/ and no Domain attribute.",
            )
        if session and self._long_lived(attrs):
            self.out.finding(
                "HTTP-COOKIE-LONGLIVED",
                "OWASP Session Management",
                "Session-like cookie lives longer than 30 days",
                Severity.LOW,
                refs,
                remediation="Give session cookies a short lifetime and renew them on use.",
            )
        if session and "domain" in attrs:
            self.out.finding(
                "HTTP-COOKIE-DOMAIN",
                "RFC 6265bis 4.1.2.3",
                "Session-like cookie is shared with all subdomains",
                Severity.LOW,
                refs,
                remediation="Leave out Domain so the cookie stays on the exact host.",
            )
        if JWT_SHAPE.match(value):
            self.out.finding(
                "HTTP-COOKIE-JWT",
                "RFC 7519",
                "Cookie value is a JWT; analyse it with the jwt tool",
                Severity.INFO,
                refs,
                remediation="Check the token with gva scan jwt, using your own copy of it.",
            )

    def _long_lived(self, attrs: dict[str, str | None]) -> bool:
        max_age = attrs.get("max-age")
        if max_age and re.fullmatch(r"\d{1,12}", max_age):
            return int(max_age) > LONG_LIVED.total_seconds()
        expires = attrs.get("expires")
        if expires:
            try:
                when = parsedate_to_datetime(expires)
            except (TypeError, ValueError):
                return False
            return when.tzinfo is not None and when - self.now > LONG_LIVED
        return False
