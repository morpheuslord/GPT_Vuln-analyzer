"""Version to CVE candidates. Every result is a hint with a confidence, never a verdict."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any, Literal, Protocol

from gva.intel.lookup import IntelLookup
from gva.tools.nmap.models import CandidateCVE, ServiceFinding

MAX_CANDIDATES = 25
# NVD version data is poor (only about 60% of reports match it), so no candidate is ever more than this sure.
CONFIDENCE_CAP = 0.6
EXACT_CONFIDENCE = 0.5
RANGE_CONFIDENCE = 0.3

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DISTRO_RE = re.compile(r"ubuntu|debian|\bdeb\d|el[5-9]\b|\.el\d|centos|red ?hat|rhel|fedora|suse|alpine", re.I)


class CpeIndex(Protocol):
    """Anything that maps a CPE 2.3 string to candidate CVEs (w7's ``CpeMatcher`` fits).

    Each returned item needs ``cve_id`` and ``confidence`` (0-1) attributes. A confidence of 0.9
    or more means the version matched exactly or sits inside a stored range.
    """

    def match(self, cpe: str) -> Iterable[Any]: ...


class CandidateMatcher:
    """Looks up CVE candidates for a service's CPEs and enriches them with KEV and EPSS."""

    def __init__(self, intel: IntelLookup | None, index: CpeIndex | None) -> None:
        self.intel = intel
        self.index = index

    @property
    def available(self) -> bool:
        """False when there is no CPE index, so callers can warn instead of staying silent."""
        return self.index is not None

    @staticmethod
    def to_cpe23(cpe: str) -> str | None:
        """Normalise a CPE 2.2 or 2.3 string to 2.3 form, or None when it is malformed or has no version."""
        cpe = cpe.strip()
        if cpe.startswith("cpe:2.3:"):
            fields = cpe.split(":")
            if len(fields) != 13:
                return None
        elif cpe.startswith("cpe:/"):
            fields = ["cpe", "2.3", *cpe[5:].split(":")]
            if len(fields) < 6:
                return None
            fields += ["*"] * (13 - len(fields))
            if len(fields) != 13:
                return None
        else:
            return None
        part, vendor, product, version = fields[2:6]
        if part not in ("a", "o", "h") or not vendor or not product or version in ("", "*", "-"):
            return None
        return ":".join(fields)

    @staticmethod
    def backport_risk(service: ServiceFinding) -> Literal["low", "medium", "high"]:
        """High when the banner names a distro (which patches without changing the version)."""
        text = f"{service.version or ''} {service.extrainfo or ''}"
        if _DISTRO_RE.search(text):
            return "high"
        return "medium" if (service.product or "").split(" ")[0].lower() in _LINUX_DAEMONS else "low"

    def match(self, service: ServiceFinding) -> list[CandidateCVE]:
        """Candidates for one service, KEV first, then EPSS, capped at 25. Empty when intel is missing."""
        if self.index is None:
            return []
        risk = self.backport_risk(service)
        found: dict[str, CandidateCVE] = {}
        for raw_cpe in service.cpe:
            cpe = self.to_cpe23(raw_cpe)
            if cpe is None:
                continue
            for item in self.index.match(cpe):
                cve_id = str(getattr(item, "cve_id", "")).upper()
                if not _CVE_RE.match(cve_id) or cve_id in found:
                    continue
                if self.intel is not None and not self.intel.has_cve(cve_id):
                    continue
                exact = float(getattr(item, "confidence", 0.0)) >= 0.9
                found[cve_id] = CandidateCVE(
                    cve_id=cve_id,
                    cpe=cpe,
                    match_basis="cpe_exact" if exact else "cpe_range",
                    confidence=min(EXACT_CONFIDENCE if exact else RANGE_CONFIDENCE, CONFIDENCE_CAP),
                    backport_risk=risk,
                    kev=self.intel.kev(cve_id) if self.intel else None,
                    epss=self.intel.epss(cve_id) if self.intel else None,
                )
        ordered = sorted(found.values(), key=lambda c: (c.kev is not True, -(c.epss or 0.0), c.cve_id))
        return ordered[:MAX_CANDIDATES]


# Daemons that distros usually patch in place, so a banner version says little.
_LINUX_DAEMONS = frozenset(
    {"openssh", "apache", "nginx", "openssl", "bind", "postfix", "exim", "samba", "proftpd", "vsftpd"}
)
