"""What an http run covered: URLs requested, status codes, headers checked, CORS probes, redirects.

URLs are shown as scheme, host and path only, so a token in a query string never shows. Cookie
values, Authorization and other secret-bearing headers are never quoted; only their count is.
"""

from __future__ import annotations

from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from gva.core.evidence import Coverage, CoverageItem
from gva.tools.http.cors import CorsResult
from gva.tools.http.models import HttpResponseRecord
from gva.tools.net_coverage import counts, item, listing, plural, sample_line

# Headers the audit reads (presence and value). Order is the order they are listed in.
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
)
# Headers whose value may be quoted in the sample: nothing here can carry a session or a secret.
SAMPLE_HEADERS = ("server", "strict-transport-security", "x-frame-options", "x-content-type-options")


def display_url(url: str) -> str:
    """Scheme, host and path only: no user:password@, no query string, no fragment."""
    parts = urlsplit(url)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return f"{parts.scheme}://{netloc}{parts.path or '/'}"


class HttpCoverage:
    """Builds the coverage record from the http tool's raw data. Pure."""

    def build(self, data: dict[str, Any]) -> Coverage:
        url = display_url(str(data.get("url", "")))
        if data.get("error") or not data.get("primary"):
            reason = sample_line(str(data.get("error") or "no response was recorded"), 160)
            return Coverage(
                summary=f"Requested {sample_line(url, 120)} once; it could not be fetched.",
                items=[item("URLs requested", f"1 ({sample_line(url, 120)})"), item("status codes seen", "none")],
                empty_reason=f"The URL could not be fetched, so no HTTP checks ran: {reason}",
            )
        primary = HttpResponseRecord.model_validate(data["primary"])
        second = HttpResponseRecord.model_validate(data["second"]) if data.get("second") else None
        cors = CorsResult.model_validate(data["cors"]) if data.get("cors") else None
        probes = cors.probes if cors else []

        requests = 1 + len(primary.redirect_chain) + (1 if second else 0) + len(probes)
        statuses: Counter[int] = Counter([primary.status])
        if second:
            statuses[second.status] += 1
        statuses.update(p.status for p in probes if p.status is not None)
        names = {name for name, _value in primary.headers}
        present = [h for h in SECURITY_HEADERS if h in names]
        missing = [h for h in SECURITY_HEADERS if h not in names]
        final = display_url(primary.url)

        items: list[CoverageItem] = [
            item("URLs requested", self._urls(url, final, requests)),
            item(
                "status codes seen",
                ", ".join(f"{code} x{n}" if n > 1 else str(code) for code, n in sorted(statuses.items())),
            ),
            item("redirects followed", self._redirects(primary)),
            item("headers received", plural(len(primary.headers), "header")),
            item("security headers checked", f"{len(present)} of {len(SECURITY_HEADERS)} present: {listing(present)}"),
            item("security headers missing", listing(missing)),
            item("cookies audited", plural(len(primary.set_cookies), "Set-Cookie header")),
            item("CSP", self._csp(primary, second)),
            item("CORS probes", self._cors(cors)),
            item("body read", self._body(primary)),
        ]
        summary = (
            f"Sent {plural(requests, 'request')} to {sample_line(final, 120)}: final status {primary.status}, "
            f"{plural(len(primary.headers), 'header')} checked, {plural(len(probes), 'CORS probe')}"
        )
        return Coverage(summary=summary + ".", items=items, sample=self._sample(primary, final))

    @staticmethod
    def _urls(start: str, final: str, requests: int) -> str:
        shown = sample_line(start, 120)
        if final != start:
            shown += f" -> {sample_line(final, 120)}"
        return f"{requests:,} to {shown}"

    @staticmethod
    def _redirects(primary: HttpResponseRecord) -> str:
        text = f"{len(primary.redirect_chain):,}"
        if primary.blocked_redirect:
            text += f", 1 not followed (outside the scope: {sample_line(display_url(primary.blocked_redirect), 100)})"
        return text

    @staticmethod
    def _csp(primary: HttpResponseRecord, second: HttpResponseRecord | None) -> str:
        enforced = bool(primary.header_values("content-security-policy"))
        report_only = bool(primary.header_values("content-security-policy-report-only"))
        state = "enforced" if enforced else ("report-only" if report_only else "absent")
        if second is not None:
            state += ", second GET made to compare nonces"
        return state

    @staticmethod
    def _cors(cors: CorsResult | None) -> str:
        if cors is None:
            return "not run"
        probes = cors.probes
        answered = sum(1 for p in probes if p.status is not None)
        reflected = sum(1 for p in probes if p.reflected)
        return f"{plural(len(probes), 'probe')} ({listing((p.name for p in probes), limit=10)}): " + counts(
            (("answered", answered), ("failed", len(probes) - answered), ("reflected the origin", reflected))
        )

    @staticmethod
    def _body(primary: HttpResponseRecord) -> str:
        kind = sample_line(primary.content_type, 60) or "no content type"
        size = f"{len(primary.body_excerpt.encode('utf-8', 'replace')):,} bytes"
        return f"{size} of {kind}" + (" (cut at the size limit)" if primary.body_truncated else "")

    @staticmethod
    def _sample(primary: HttpResponseRecord, final: str) -> list[str]:
        version = primary.http_version.strip()
        if version and not version.upper().startswith("HTTP/"):
            version = f"HTTP/{version}"
        version = f"{version} " if version else ""
        lines = [sample_line(f"{version}{primary.status} {final}", 120)]
        for name in SAMPLE_HEADERS:
            value = primary.first(name)
            if value:
                lines.append(sample_line(f"{name}: {value}", 120))
        return lines[:5]
