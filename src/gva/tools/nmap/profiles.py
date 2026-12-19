"""The ten curated nmap scan profiles, ported from GVA 1.x."""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel, ConfigDict

from gva.errors import ConfigError
from gva.scope import SafetyTier

# nmap options that need raw sockets (root or CAP_NET_RAW).
PRIVILEGED_FLAGS = frozenset(
    ("-O", "-A", "-sS", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sO", "-PE", "-PP", "-PM", "-PO")
)

# Profiles up to this number only make benign TCP connections; the rest are intrusive.
LAST_SAFE_PROFILE = 4


class NmapProfile(BaseModel):
    """One named scan profile: its arguments, what it does and how risky it is."""

    model_config = ConfigDict(frozen=True)

    number: int
    name: str
    args: tuple[str, ...]
    description: str

    DEFAULT: ClassVar[int] = 1

    @property
    def needs_root(self) -> bool:
        """True when any argument needs raw-socket privileges."""
        return any(arg in PRIVILEGED_FLAGS for arg in self.args)

    @property
    def tier(self) -> SafetyTier:
        """Profiles 1-4 are safe_active; 5-10 run NSE vuln scripts or raw scans and are intrusive."""
        return SafetyTier.SAFE_ACTIVE if self.number <= LAST_SAFE_PROFILE else SafetyTier.INTRUSIVE

    @classmethod
    def get(cls, number: int) -> NmapProfile:
        """Look a profile up by number; unknown numbers are a configuration error, never a silent fallback."""
        try:
            return PROFILES[number]
        except KeyError:
            raise ConfigError(f"unknown nmap profile {number}; choose 1-{max(PROFILES)}") from None


def _profile(number: int, name: str, args: str, description: str) -> NmapProfile:
    return NmapProfile(number=number, name=name, args=tuple(args.split()), description=description)


PROFILES: dict[int, NmapProfile] = {
    p.number: p
    for p in (
        _profile(1, "Quick", "-Pn -sT -sV -T4 --top-ports 100", "Top 100 TCP ports with service versions."),
        _profile(2, "Standard", "-Pn -sT -sV -sC -T4 --top-ports 1000", "Top 1000 ports, versions, default scripts."),
        _profile(3, "Full TCP", "-Pn -sT -sV -p- -T4", "Every TCP port with service versions. Slower."),
        _profile(
            4,
            "Web services",
            "-Pn -sT -sV -T4 -p 80,443,8080,8443,8000,8888,3000,5000 "
            "--script=http-title,http-headers,http-methods,http-server-header",
            "HTTP and HTTPS focused scan of common web ports.",
        ),
        _profile(
            5, "Vulnerability", "-Pn -sT -sV -T4 --script=vuln", "NSE vulnerability scripts over versioned services."
        ),
        _profile(
            6, "Stealth SYN", "-Pn -sS -sV -T4 --top-ports 1000", "Half-open SYN scan of the top 1000 ports. Root."
        ),
        _profile(7, "OS & service", "-Pn -sS -sV -O -T4", "SYN scan with OS fingerprinting. Root."),
        _profile(8, "Aggressive", "-Pn -A -T4", "OS, versions, default scripts and traceroute. Root."),
        _profile(9, "UDP top", "-Pn -sU -sV -T4 --top-ports 50", "Top 50 UDP services. Root, slow."),
        _profile(
            10,
            "Deep audit",
            "-Pn -sS -sV -O -p- -T4 --script=default,vuln",
            "Full-port SYN scan with OS detection and vuln scripts. Root, very slow.",
        ),
    )
}
