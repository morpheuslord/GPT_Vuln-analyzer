"""Which ports nmap may probe: the profile's own selection, fitted inside the scope's port rules."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from gva.errors import ScopeViolation
from gva.tools.nmap.profiles import NmapProfile

ALL_PORTS = range(1, 65536)


class PortPlan:
    """Rewrites a profile's port arguments so nmap never touches a port the scope refuses.

    nmap chooses ports in three ways: an explicit ``-p`` list, ``-p-`` for every port, or
    ``--top-ports N`` (nmap's own default is its 1000 most common ports). A ``ports`` override
    from the user is checked port by port and refused outright if any port is out of scope. An
    explicit profile list is filtered port by port. The other selections keep their meaning and
    gain ``--exclude-ports`` for every port the scope refuses, which nmap applies before it picks
    its top ports. Every decision goes through ``check_port``, so the guard's own rules (deny wins,
    no allow rules means every port) are the only authority.
    """

    SELECTION_FLAGS = frozenset({"-p", "--top-ports"})  # each takes the next argument as its value

    def __init__(self, check_port: Callable[[int], None]) -> None:
        """``check_port`` is ``ScopeGuard.check_port``: it raises ``ScopeViolation`` for a refused port."""
        self.check_port = check_port
        self.notes: list[str] = []

    # ---- port list text ------------------------------------------------------------------

    @staticmethod
    def expand(spec: str) -> list[int]:
        """Every port in a list like ``80,443,8000-8100``, in order, without repeats."""
        seen: dict[int, None] = {}
        for part in spec.split(","):
            low, _, high = part.strip().partition("-")
            seen.update(dict.fromkeys(range(int(low), int(high or low) + 1)))
        return list(seen)

    @staticmethod
    def compress(ports: Iterable[int]) -> str:
        """The shortest list text for a set of ports, for example ``1-79,81-442``."""
        ordered = sorted(set(ports))
        runs: list[str] = []
        start = 0
        while start < len(ordered):
            end = start
            while end + 1 < len(ordered) and ordered[end + 1] == ordered[end] + 1:
                end += 1
            runs.append(str(ordered[start]) if start == end else f"{ordered[start]}-{ordered[end]}")
            start = end + 1
        return ",".join(runs)

    # ---- planning ------------------------------------------------------------------------

    def allowed(self, port: int) -> bool:
        """True when the scope lets nmap probe this port."""
        try:
            self.check_port(port)
        except ScopeViolation:
            return False
        return True

    @classmethod
    def without_selection(cls, args: Iterable[str]) -> list[str]:
        """The profile arguments with every port-selection flag (and its value) taken out."""
        kept: list[str] = []
        skip = False
        for arg in args:
            if skip:
                skip = False
            elif arg in cls.SELECTION_FLAGS:
                skip = True
            elif arg != "-p-":
                kept.append(arg)
        return kept

    @staticmethod
    def explicit_list(args: list[str]) -> str | None:
        """The value of the profile's ``-p`` option, or None when it uses ``-p-``, top ports or the default."""
        if "-p" in args:
            index = args.index("-p")
            return args[index + 1] if index + 1 < len(args) else None
        return None

    def scan_args(self, profile: NmapProfile, override: str | None = None) -> list[str]:
        """The profile's arguments with a port selection the scope allows. Raises ``ScopeViolation``."""
        args = list(profile.args)
        if override:
            for port in self.expand(override):
                self.check_port(port)  # the user asked for these ports by name, so refuse rather than drop
            return [*self.without_selection(args), "-p", override]

        listed = self.explicit_list(args)
        if listed is not None:
            wanted = self.expand(listed)
            kept = [p for p in wanted if self.allowed(p)]
            if not kept:
                raise ScopeViolation(
                    f"none of nmap profile {profile.number}'s ports ({listed}) are allowed by the scope"
                )
            if len(kept) == len(wanted):
                return args
            dropped = self.compress(set(wanted) - set(kept))
            self.notes.append(f"Ports {dropped} were left out of the scan because the scope does not allow them.")
            return [*self.without_selection(args), "-p", self.compress(kept)]

        refused = [p for p in ALL_PORTS if not self.allowed(p)]
        if not refused:
            return args
        if len(refused) == len(ALL_PORTS):
            raise ScopeViolation("the scope's port rules refuse every port, so nmap cannot scan anything")
        self.notes.append("nmap was told to skip the ports the scope does not allow (--exclude-ports).")
        return [*args, "--exclude-ports", self.compress(refused)]
