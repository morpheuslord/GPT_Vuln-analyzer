"""Content-Security-Policy parsing and bypass modelling.

Presence checks under-report risk: most allow-list policies can be bypassed (Weichselbaum et al., CCS 2016).
So besides the usual keyword rules this models bypasses through JSONP, library and user-content hosts.
Everything here is modelled from a catalogue; no host is ever contacted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from pydantic import JsonValue

from gva.core.evidence import Severity
from gva.tools.web_report import ReportBuilder

MAX_POLICY = 20_000
MAX_DIRECTIVES = 100
SCRIPT_KEYWORDS = {"'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'wasm-unsafe-eval'"}
NONCE = re.compile(r"^'nonce-([^']*)'$", re.I)
HASH = re.compile(r"^'sha(256|384|512)-[A-Za-z0-9+/=_-]+'$", re.I)
BASE64ISH = re.compile(r"^[A-Za-z0-9+/_=-]+$")
WILDCARD_SOURCES = {"*", "https:", "http:", "data:"}


@dataclass(frozen=True)
class BypassHost:
    """One catalogue entry: a host whose content can be abused to run script past an allow-list."""

    entry_id: str
    host: str
    kind: str  # jsonp, angular, open-upload or cdn
    why: str
    path: str | None = None


class JsonpCatalog:
    """Versioned list of hosts known to serve JSONP endpoints, script gadgets or arbitrary user content."""

    VERSION = "2026.12"
    ENTRIES = (
        BypassHost("CSP-HOST-001", "ajax.googleapis.com", "angular",
            "serves AngularJS, whose template injection runs script"),
        BypassHost("CSP-HOST-002", "accounts.google.com", "jsonp", "JSONP callback on the OAuth revoke endpoint",
            "/o/oauth2/revoke"),
        BypassHost("CSP-HOST-003", "www.google.com", "jsonp", "JSONP callback on the search suggestions endpoint",
            "/complete/search"),
        BypassHost("CSP-HOST-004", "cdnjs.cloudflare.com", "angular", "hosts old AngularJS and other script gadgets"),
        BypassHost("CSP-HOST-005", "cdn.jsdelivr.net", "open-upload", "serves any npm or GitHub file on request"),
        BypassHost("CSP-HOST-006", "unpkg.com", "open-upload", "serves any npm package file on request"),
        BypassHost("CSP-HOST-007", "*.cloudfront.net", "cdn", "any CloudFront tenant can host attacker script"),
        BypassHost("CSP-HOST-008", "*.amazonaws.com", "open-upload", "S3 and similar buckets can host attacker script"),
        BypassHost("CSP-HOST-009", "*.azurewebsites.net", "open-upload", "any Azure site can host attacker script"),
        BypassHost("CSP-HOST-010", "*.herokuapp.com", "open-upload", "any Heroku app can host attacker script"),
        BypassHost("CSP-HOST-011", "*.github.io", "open-upload", "any GitHub Pages site can host attacker script"),
        BypassHost("CSP-HOST-012", "*.googleapis.com", "jsonp", "includes hosts with JSONP endpoints and AngularJS"),
        BypassHost("CSP-HOST-013", "www.youtube.com", "jsonp", "JSONP callback on the oEmbed endpoint", "/oembed"),
        BypassHost("CSP-HOST-014", "*.appspot.com", "open-upload", "any App Engine app can host attacker script"),
        BypassHost("CSP-HOST-015", "*.firebaseapp.com", "open-upload", "any Firebase project can host attacker script"),
    )  # fmt: skip

    @staticmethod
    def _covers(source: str, entry: str) -> bool:
        """True when the CSP source host ``source`` allows the catalogue host pattern ``entry``."""
        if source == entry:
            return True
        if source.startswith("*."):
            tail = source[1:]  # ".example.com"
            return entry.endswith(tail) or entry == source
        if entry.startswith("*."):
            return source.endswith(entry[1:])
        return False

    def match(self, source: str) -> list[BypassHost]:
        """Catalogue entries a single CSP source expression would allow."""
        text = source.strip().lower()
        if "://" not in text:
            text = "//" + text if not text.endswith(":") else text
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        if not host:
            return []
        path = parts.path if parts.path not in ("", "/") else None
        hits = []
        for entry in self.ENTRIES:
            if not self._covers(host, entry.host):
                continue
            if path is not None and not (entry.path and entry.path.startswith(path)):
                continue  # a path-limited source only matters if the known endpoint lives under that path
            hits.append(entry)
        exact = [h for h in hits if not h.host.startswith("*.")]
        return exact or hits


class CspAnalyser:
    """Parses CSP headers, adds facts and findings, and reports which directives and nonces were seen."""

    def __init__(self, out: ReportBuilder, catalogue: JsonpCatalog | None = None, check_hosts: bool = True) -> None:
        self.out = out
        self.catalogue = catalogue if check_hosts else None
        self.nonces: set[str] = set()
        self.directives: set[str] = set()
        self._counter = 0

    def analyse(
        self, enforced: list[str], report_only: list[str], other_nonces: set[str] | None = None, html: bool = True
    ) -> set[str]:
        """Analyse every policy from the response. Returns the directive names of the enforced policies."""
        if not enforced and report_only:
            self.out.finding(
                "HTTP-CSP-REPORT-ONLY",
                "W3C CSP3",
                "CSP is report-only and enforces nothing",
                Severity.MEDIUM,
                [],
                remediation="Move the policy to Content-Security-Policy once the reports are clean.",
            )
        for header in enforced:
            for policy in self._split(header):
                self._policy(policy, other_nonces or set(), html)
        self.out.fact("http.csp.nonce_count", "http.csp", len(self.nonces))
        return set(self.directives)

    @staticmethod
    def _split(header: str) -> list[str]:
        """A header can carry several comma-separated policies; each is enforced on its own."""
        return [p for p in header[:MAX_POLICY].split(",") if p.strip()] or [""]

    @staticmethod
    def parse(policy: str) -> dict[str, list[str]]:
        """Directive name -> sources. The first occurrence of a directive wins; extras are ignored."""
        parsed: dict[str, list[str]] = {}
        for chunk in policy.split(";")[:MAX_DIRECTIVES]:
            tokens = chunk.split()
            if tokens and tokens[0].lower() not in parsed:
                parsed[tokens[0].lower()] = tokens[1:]
        return parsed

    def _policy(self, policy: str, other_nonces: set[str], html: bool) -> None:
        self._counter += 1
        n = self._counter
        parsed = self.parse(policy)
        self.directives |= set(parsed)
        # Directive names are attacker text too, so they travel as list values (which quarantine cleans),
        # never as object keys. The policy text itself reaches the model only as the quarantined header span.
        shown: list[JsonValue] = [[name, *values[:20]] for name, values in list(parsed.items())[:30]]
        fid = self.out.fact(f"http.csp.{n}", "http.csp", shown)
        if not parsed:
            self.out.finding(
                "HTTP-CSP-EMPTY",
                "W3C CSP3",
                "Content-Security-Policy is empty",
                Severity.LOW,
                [fid],
                remediation="Define script-src, object-src and base-uri.",
            )
            return
        script_name = "script-src" if "script-src" in parsed else "default-src" if "default-src" in parsed else None
        sources = parsed.get(script_name or "", [])
        lowered = [s.lower() for s in sources]
        nonces = {m.group(1) for s in sources if (m := NONCE.match(s))}
        hashes = [s for s in sources if HASH.match(s)]
        self.nonces |= nonces
        strict_dynamic = "'strict-dynamic'" in lowered
        neutralised = bool(nonces or hashes or strict_dynamic)
        if script_name is None:
            self.out.finding(
                "HTTP-CSP-NO-SCRIPT-SRC",
                "W3C CSP3",
                "CSP does not restrict scripts (no script-src or default-src)",
                Severity.MEDIUM if html else Severity.LOW,
                [fid],
                remediation="Add a script-src that uses nonces or hashes with 'strict-dynamic'.",
            )
        if "'unsafe-inline'" in lowered:
            if neutralised:
                self.out.finding(
                    "HTTP-CSP-UNSAFE-INLINE-IGNORED",
                    "W3C CSP3",
                    "'unsafe-inline' is ignored because a nonce or hash is present",
                    Severity.INFO,
                    [fid],
                    remediation="Keep the nonce or hash; 'unsafe-inline' only matters for old browsers.",
                )
            else:
                self.out.finding(
                    "HTTP-CSP-UNSAFE-INLINE",
                    "Weichselbaum et al. 2016",
                    "script-src allows unsafe-inline without a nonce or hash",
                    Severity.HIGH,
                    [fid],
                    description="Injected inline script runs, so the policy does not stop XSS.",
                    remediation="Remove 'unsafe-inline' and add per-response nonces or hashes.",
                    cwe="CWE-79",
                )
        if "'unsafe-eval'" in lowered:
            self.out.finding(
                "HTTP-CSP-UNSAFE-EVAL",
                "W3C CSP3",
                "script-src allows unsafe-eval",
                Severity.MEDIUM,
                [fid],
                remediation="Remove 'unsafe-eval' and avoid eval-like APIs.",
            )
        for directive in ("script-src", "default-src", "object-src"):
            wild = [s for s in parsed.get(directive, []) if s.lower() in WILDCARD_SOURCES]
            if wild and not (directive == "default-src" and "script-src" in parsed and "object-src" in parsed):
                self.out.finding(
                    "HTTP-CSP-WILDCARD",
                    "Weichselbaum et al. 2016",
                    f"{directive} allows any origin ({', '.join(wild)})",
                    Severity.HIGH if directive != "default-src" else Severity.MEDIUM,
                    [fid],
                    remediation=f"Replace the wildcard in {directive} with specific hosts, nonces or hashes.",
                )
        if any(s.lower().startswith("http://") for s in sources):
            self.out.finding(
                "HTTP-CSP-HTTP-SOURCE",
                "W3C CSP3",
                "script-src allows plain http sources",
                Severity.MEDIUM,
                [fid],
                remediation="Allow only https sources.",
            )
        if "object-src" not in parsed and "default-src" not in parsed:
            self.out.finding(
                "HTTP-CSP-MISSING-OBJECT-SRC",
                "Weichselbaum et al. 2016",
                "object-src is not restricted",
                Severity.MEDIUM,
                [fid],
                remediation="Add object-src 'none'.",
            )
        if "base-uri" not in parsed:
            self.out.finding(
                "HTTP-CSP-MISSING-BASE-URI",
                "Weichselbaum et al. 2016",
                "base-uri is not restricted",
                Severity.MEDIUM,
                [fid],
                description="An injected base tag can redirect relative script URLs.",
                remediation="Add base-uri 'none' or 'self'.",
            )
        for nonce in nonces:
            if len(nonce) < 22 or not BASE64ISH.match(nonce):
                self.out.finding(
                    "HTTP-CSP-NONCE-WEAK",
                    "W3C CSP3",
                    "Nonce is shorter than 128 bits of base64 or not base64",
                    Severity.MEDIUM,
                    [fid],
                    remediation="Generate nonces from a secure random source, at least 128 bits, per response.",
                )
        if nonces & other_nonces:
            self.out.finding(
                "HTTP-CSP-NONCE-REUSE",
                "W3C CSP3",
                "The same nonce was served on two requests",
                Severity.HIGH,
                [fid],
                description="A reused nonce can be copied into injected script.",
                remediation="Generate a fresh nonce for every response.",
                cwe="CWE-330",
            )
        if nonces and strict_dynamic and "'unsafe-inline'" not in lowered:
            self.out.finding(
                "HTTP-CSP-STRICT-DYNAMIC-OK",
                "W3C CSP3",
                "script-src uses nonces with strict-dynamic",
                Severity.INFO,
                [fid],
                remediation="No change needed.",
            )
        if not strict_dynamic:
            self._bypasses(script_name, sources, fid)

    def _bypasses(self, directive: str | None, sources: list[str], fid: str | None) -> None:
        """Model JSONP and CDN bypasses. With strict-dynamic, host allow-lists are ignored, so none apply."""
        if self.catalogue is None or directive is None:
            return
        for source in sources:
            if source.lower() in SCRIPT_KEYWORDS or source.startswith("'") or source.lower() in WILDCARD_SOURCES:
                continue
            for entry in self.catalogue.match(source):
                evidence = self.out.fact(
                    f"http.csp.bypass.{entry.entry_id}", "http.csp.bypass",
                    {"directive": directive, "source": source[:200], "catalogue_id": entry.entry_id, "kind": entry.kind,
                     "why": entry.why, "catalogue_version": JsonpCatalog.VERSION, "modelled": True},
                )  # fmt: skip
                jsonp = entry.kind in ("jsonp", "angular")
                self.out.finding(
                    "HTTP-CSP-JSONP-BYPASS" if jsonp else "HTTP-CSP-CDN-BYPASS",
                    "Weichselbaum et al. 2016",
                    f"Allow-listed host {entry.host} can be used to bypass the policy (modelled, not tested)",
                    Severity.HIGH if jsonp else Severity.MEDIUM,
                    [fid, evidence],
                    description=f"{entry.host} {entry.why}.",
                    remediation="Drop the host from script-src and use nonces or hashes with 'strict-dynamic'.",
                    confidence=0.7,
                )
