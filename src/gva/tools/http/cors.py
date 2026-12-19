"""CORS probing and evaluation. Probes are plain GET requests with an Origin header, plus one OPTIONS preflight."""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.core.progress import ProgressReporter, ProgressTask
from gva.tools.http.fetcher import FetchError, SafeFetcher
from gva.tools.web_report import ReportBuilder


class CorsProbe(BaseModel):
    """One request and what the server answered. ``reflected`` means the Origin we sent came back in ACAO."""

    name: str
    origin: str
    status: int | None = None
    acao: str | None = None
    acac: str | None = None
    vary_origin: bool = False
    acam: str | None = None
    reflected: bool = False
    preflight: bool = False
    error: str | None = None


class CorsResult(BaseModel):
    probes: list[CorsProbe] = []
    response_kind: str = "other"


class CorsProber:
    """Sends the probe origins as ``Origin`` headers on GET requests to the target, plus one OPTIONS preflight.

    Origins are only header values: no request ever goes to them. The arbitrary-origin probe uses
    the reserved ``.invalid`` suffix; the look-alike probes are built from the target's own name.
    """

    MAX_ERRORS = 3

    def __init__(self, fetcher: SafeFetcher) -> None:
        self.fetcher = fetcher

    def origins(self, url: str, extra: list[str]) -> dict[str, str]:
        """Name -> Origin value for every probe. The random-looking label is derived from the URL, so it is stable."""
        parts = urlsplit(url)
        host, scheme = parts.hostname or "", parts.scheme or "https"
        tag = hashlib.sha256(url.encode()).hexdigest()[:8]
        probes = {
            "reflect": f"https://gva-probe-{tag}.invalid",
            "null": "null",
            "prefix": f"{scheme}://{host}.gva-probe.invalid",
            "suffix": f"{scheme}://gva-probe-{host}",
            "subdomain": f"{scheme}://gva-probe.{host}",
            "dot": f"{scheme}://{host.replace('.', 'x', 1)}",
        }
        if scheme == "https":
            probes["http"] = f"http://{host}"
        for index, origin in enumerate(extra):
            probes[f"extra{index}"] = origin
        return probes

    async def probe(
        self, url: str, extra: list[str] | None = None, *, progress: ProgressReporter | None = None
    ) -> CorsResult:
        """Send one GET per probe origin, then one preflight. ``progress`` reports each request."""
        progress = progress or ProgressReporter(None, "")
        result = CorsResult()
        origins = self.origins(url, extra or [])
        await progress.stage(f"http: sending {len(origins) + 1} CORS probe(s)", probes=len(origins) + 1)
        async with progress.task("CORS probes", total=len(origins) + 1, unit="requests") as task:
            await self._origin_probes(url, origins, result, task, progress)
            await self._preflight(url, result, progress)
            await task.advance(item="preflight")
        return result

    async def _origin_probes(
        self, url: str, origins: dict[str, str], result: CorsResult, task: ProgressTask, progress: ProgressReporter
    ) -> None:
        errors = 0
        for name, origin in origins.items():
            if errors >= self.MAX_ERRORS:
                await progress.warning(f"http: CORS probes stopped after {errors} failed requests")
                await task.set_total(task.current + 1)  # only the preflight is left
                break
            probe = CorsProbe(name=name, origin=origin)
            try:
                resp = await self.fetcher.fetch("GET", url, {"Origin": origin})
            except FetchError as exc:
                probe.error = str(exc)[:200]
                errors += 1
                await progress.warning(f"http: CORS probe {name} failed ({type(exc.__cause__ or exc).__name__})")
            else:
                probe.status = resp.status
                probe.acao = resp.first("access-control-allow-origin")
                probe.acac = resp.first("access-control-allow-credentials")
                probe.vary_origin = any("origin" in v.lower() for v in resp.header_values("vary"))
                probe.reflected = probe.acao == origin
                result.response_kind = resp.kind if name == "reflect" else result.response_kind
            result.probes.append(probe)
            await task.advance(item=name)

    async def _preflight(self, url: str, result: CorsResult, progress: ProgressReporter) -> None:
        reflect = self.origins(url, [])["reflect"]
        try:
            resp = await self.fetcher.fetch("OPTIONS", url, {"Origin": reflect, "Access-Control-Request-Method": "GET"})
            result.probes.append(
                CorsProbe(
                    name="preflight", origin=reflect, status=resp.status, preflight=True,
                    acao=resp.first("access-control-allow-origin"), acac=resp.first("access-control-allow-credentials"),
                    acam=resp.first("access-control-allow-methods"),
                    reflected=resp.first("access-control-allow-origin") == reflect,
                )
            )  # fmt: skip
        except FetchError as exc:
            result.probes.append(CorsProbe(name="preflight", origin=reflect, preflight=True, error=str(exc)[:200]))
            await progress.warning(f"http: CORS preflight failed ({type(exc.__cause__ or exc).__name__})")


class CorsEvaluator:
    """Turns probe results into findings. Only a reflected origin plus credentials may be called exploitable."""

    PATTERN_PROBES = ("prefix", "suffix", "dot")

    def __init__(self, out: ReportBuilder) -> None:
        self.out = out

    def evaluate(self, result: CorsResult) -> None:
        by_name = {p.name: p for p in result.probes}
        ran = [p for p in result.probes if p.error is None and not p.preflight]
        if not ran:
            self.out.skip("CORS probes: none of the probe requests completed")
            return
        facts = {
            p.name: self.out.fact(
                f"cors.{p.name}", "cors.probe",
                {"origin": p.origin, "status": p.status, "acao": (p.acao or "")[:200], "acac": (p.acac or "")[:20],
                 "reflected": p.reflected, "vary_origin": p.vary_origin, "acam": (p.acam or "")[:200]},
            )
            for p in result.probes
            if p.error is None
        }  # fmt: skip
        creds = {name: (p.acac or "").strip().lower() == "true" for name, p in by_name.items()}
        reflect = by_name.get("reflect")
        exploitable = any(
            by_name[name].reflected and creds[name]
            for name in ("reflect", "null", *self.PATTERN_PROBES)
            if name in by_name
        )
        verdict = self.out.fact("cors.exploitable_by_probe", "cors.verdict", exploitable)
        if reflect and reflect.reflected:
            self.out.finding(
                "CORS-REFLECT-CREDS" if creds["reflect"] else "CORS-REFLECT",
                "Chen et al. 2018",
                "Any origin is reflected with credentials allowed (exploitable, shown by probe)"
                if creds["reflect"]
                else "Any origin is reflected without credentials",
                Severity.HIGH if creds["reflect"] else Severity.MEDIUM,
                [facts.get("reflect"), verdict],
                description="The server echoed an arbitrary origin back in Access-Control-Allow-Origin.",
                remediation="Compare Origin against an exact allow-list and never echo it back unchecked.",
                cwe="CWE-942",
            )
        null = by_name.get("null")
        if null and null.reflected:
            self.out.finding(
                "CORS-NULL",
                "Chen et al. 2018",
                "The null origin is allowed",
                Severity.HIGH if creds["null"] else Severity.LOW,
                [facts.get("null"), verdict],
                description="Sandboxed frames and local files send Origin: null.",
                remediation="Remove null from the allow-list.",
                cwe="CWE-942",
            )
        hit = [n for n in self.PATTERN_PROBES if n in by_name and by_name[n].reflected]
        if hit and not (reflect and reflect.reflected):
            with_creds = any(creds[n] for n in hit)
            self.out.finding(
                "CORS-PREFIX-SUFFIX",
                "Chen et al. 2018",
                f"Origin check accepts look-alike origins ({', '.join(hit)})",
                Severity.HIGH if with_creds else Severity.MEDIUM,
                [*(facts.get(n) for n in hit), verdict],
                description="The allow-list matches on a prefix, suffix or unescaped pattern.",
                remediation="Match the whole origin exactly, with dots escaped if a pattern is unavoidable.",
                cwe="CWE-942",
            )
        sub = by_name.get("subdomain")
        if sub and sub.reflected and not (reflect and reflect.reflected):
            self.out.finding(
                "CORS-SUBDOMAIN-TRUST",
                "Chen et al. 2018",
                "Every subdomain is trusted",
                Severity.MEDIUM if creds["subdomain"] else Severity.LOW,
                [facts.get("subdomain")],
                description="A takeover or XSS on any subdomain becomes access to this origin's data.",
                remediation="List the exact subdomains that need access.",
            )
        http = by_name.get("http")
        if http and http.reflected and not (reflect and reflect.reflected):
            self.out.finding(
                "CORS-HTTP-ORIGIN",
                "Chen et al. 2018",
                "A plain http origin is trusted by an https site",
                Severity.MEDIUM if creds["http"] else Severity.LOW,
                [facts.get("http")],
                remediation="Allow only https origins.",
            )
        for probe in ran:
            if probe.acao == "*":
                self.out.finding(
                    "CORS-WILDCARD-CREDS" if creds[probe.name] else "CORS-WILDCARD",
                    "Fetch Standard",
                    "Wildcard origin with credentials flag (browsers reject it)"
                    if creds[probe.name]
                    else "Any origin may read this response",
                    Severity.LOW if creds[probe.name] or result.response_kind == "json" else Severity.INFO,
                    [facts.get(probe.name)],
                    remediation="Use an exact origin list if the response is not public.",
                )
                break
        reflected = [p for p in ran if p.reflected]
        if reflected and not all(p.vary_origin for p in reflected):
            self.out.finding(
                "CORS-NO-VARY",
                "Fetch Standard",
                "Dynamic Access-Control-Allow-Origin without Vary: Origin",
                Severity.LOW,
                [facts.get(p.name) for p in reflected],
                description="Caches can serve one origin's answer to another.",
                remediation="Send Vary: Origin whenever the allowed origin depends on the request.",
            )
        pre = by_name.get("preflight")
        if pre is None or pre.error is not None or not pre.acam:
            return  # no usable preflight answer to judge
        if "*" in pre.acam or (pre.reflected and creds["preflight"]):
            self.out.finding(
                "CORS-PREFLIGHT-WILD-METHODS",
                "Fetch Standard",
                "Preflight answer is overly broad",
                Severity.LOW,
                [facts.get("preflight")],
                remediation="Answer preflights with only the methods and headers that are needed.",
            )
