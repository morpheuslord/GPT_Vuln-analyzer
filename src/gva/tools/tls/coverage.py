"""What a tls run covered: endpoint, protocols and suites tested, certificate read, handshake failures."""

from __future__ import annotations

from datetime import UTC, datetime

from gva.core.evidence import Coverage, CoverageItem
from gva.tools.net_coverage import item, listing, plural, sample_line
from gva.tools.tls.models import PROTOCOLS, CertInfo, TlsObservation

# Words in a skipped-check note that mean a handshake or connection did not complete.
_HANDSHAKE_TROUBLE = ("failed", "reset", "nothing could be negotiated", "did not complete", "did not answer")


class TlsCoverage:
    """Builds the coverage record from a ``TlsObservation``. Pure."""

    def build(
        self,
        obs: TlsObservation,
        endpoint: str,
        profile: str,
        addresses: list[str] | None = None,
        now: datetime | None = None,
    ) -> Coverage:
        now = now or datetime.now(UTC)
        offered = [p for p in PROTOCOLS if obs.protocols.get(p) is True]
        refused = [p for p in PROTOCOLS if obs.protocols.get(p) is False]
        untested = [p for p in PROTOCOLS if obs.protocols.get(p) is None]
        suites = sum(len(entries) for entries in obs.ciphers.values())
        troubles = [note for note in obs.skipped if any(word in note for word in _HANDSHAKE_TROUBLE)]
        engine = "testssl.sh" if obs.engine == "testssl" else "built-in prober"
        if obs.engine_version:
            engine += f" ({sample_line(obs.engine_version, 60)})"
        endpoint_text = sample_line(endpoint, 120)
        if addresses:
            endpoint_text += f" ({listing((sample_line(a, 45) for a in addresses), limit=3)})"
        vulns = obs.vulnerabilities.values()
        ran = sum(1 for v in vulns if v.vulnerable is not None)

        items: list[CoverageItem] = [
            item("endpoint probed", endpoint_text),
            item("engine", engine),
            item("profile compared", profile),
            item("protocols tested", self._protocols(offered, refused, untested)),
            item(
                "cipher suites accepted",
                f"{suites:,} across {plural(len([k for k, v in obs.ciphers.items() if v]), 'protocol')}",
            ),
            item("certificate", self._certificate(obs.certificate, now)),
            item("chain", self._chain(obs.certificate)),
            item("handshake failures", f"{len(troubles):,}" + (f": {listing(troubles, limit=3)}" if troubles else "")),
            item(
                "named vulnerability checks",
                f"{ran:,} run, {sum(1 for v in vulns if v.vulnerable):,} vulnerable, "
                f"{len(obs.vulnerabilities) - ran:,} not run",
            ),
            item("HSTS", self._hsts(obs)),
            item("checks skipped", f"{len(obs.skipped):,}"),
        ]
        empty_reason = None
        if not offered and obs.certificate is None:
            why = f" ({sample_line(troubles[0], 120)})" if troubles else ""
            empty_reason = f"No TLS handshake succeeded with {endpoint_text}, so nothing was read{why}."
        summary = (
            f"Probed {endpoint_text} with the {engine}: {plural(len(PROTOCOLS) - len(untested), 'protocol')} "
            f"tested, {len(offered):,} offered, {plural(suites, 'cipher suite')} accepted"
        )
        if obs.certificate is not None:
            summary += ", certificate read"
        return Coverage(summary=summary + ".", items=items, sample=self._sample(obs), empty_reason=empty_reason)

    @staticmethod
    def _protocols(offered: list[str], refused: list[str], untested: list[str]) -> str:
        parts = [f"offered {listing(offered)}"]
        if refused:
            parts.append(f"not offered {listing(refused)}")
        if untested:
            parts.append(f"not tested {listing(untested)}")
        return "; ".join(parts)

    @staticmethod
    def _certificate(cert: CertInfo | None, now: datetime) -> str:
        if cert is None:
            return "not read"
        subject = sample_line(cert.subject_cn or "no common name", 80)
        issuer = sample_line(cert.issuer or "unknown issuer", 80)
        text = f"subject {subject}, issuer {issuer}, {plural(len(cert.sans), 'name')} in SAN"
        if cert.not_after is not None:
            expiry = cert.not_after if cert.not_after.tzinfo else cert.not_after.replace(tzinfo=UTC)
            days = (expiry - now).days
            when = f"in {plural(days, 'day')}" if days >= 0 else f"{plural(-days, 'day')} ago"
            text += f", expires {expiry:%Y-%m-%d} ({when})"
        return text

    @staticmethod
    def _chain(cert: CertInfo | None) -> str:
        if cert is None:
            return "not checked"
        trusted = {True: "trusted", False: "not trusted", None: "trust not checked"}[cert.chain_trusted]
        match = {True: "name matches", False: "name does not match", None: "name match not checked"}
        return f"{trusted}, {match[cert.hostname_match]}"

    @staticmethod
    def _hsts(obs: TlsObservation) -> str:
        if obs.hsts_max_age is None:
            return "not read"
        if obs.hsts_max_age == 0:
            return "read, header absent or max-age 0"
        return f"read, max-age {obs.hsts_max_age:,}"

    @staticmethod
    def _sample(obs: TlsObservation) -> list[str]:
        lines: list[str] = []
        cert = obs.certificate
        if cert is not None:
            expiry = f" not after {cert.not_after:%Y-%m-%d}" if cert.not_after else ""
            lines.append(
                sample_line(f"certificate CN={cert.subject_cn or '-'} issuer={cert.issuer or '-'}{expiry}", 160)
            )
        for protocol in reversed(PROTOCOLS):
            for entry in obs.ciphers.get(protocol, [])[:2]:
                bits = f" {entry.bits} bits" if entry.bits else ""
                lines.append(sample_line(f"{protocol} {entry.name}{bits}", 120))
        return lines[:5]
