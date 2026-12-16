"""How the rest of GVA asks the offline intel store about identifiers.

Validators use it to accept a CVE, CWE or ATT&CK ID only when it really exists; scoring uses
KEV and EPSS. All lookups are local; nothing here touches the network.

Owned by Foundation Task 7 (interface, ``NullIntel``, ``LocalIntel`` schema). The loaders
that fill the database arrive in workstream ``w7-intel``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable


@runtime_checkable
class IntelLookup(Protocol):
    """Read-only questions about known identifiers."""

    def has_cve(self, cve_id: str) -> bool:
        """True when the CVE exists in the snapshot."""
        ...

    def has_cwe(self, cwe_id: str) -> bool:
        """True when the CWE exists in the snapshot."""
        ...

    def has_attack(self, technique_id: str) -> bool:
        """True when the ATT&CK technique (``T1234`` or ``T1234.001``) exists."""
        ...

    def kev(self, cve_id: str) -> bool | None:
        """True if on CISA KEV, False if not, None when there is no KEV snapshot."""
        ...

    def epss(self, cve_id: str) -> float | None:
        """EPSS probability (0-1), or None when unknown."""
        ...

    def snapshot_age_days(self) -> float | None:
        """Age of the oldest snapshot in days, or None when nothing has been downloaded."""
        ...


class NullIntel:
    """Intel used when no snapshot exists: knows nothing, so every lookup is False or None."""

    def has_cve(self, cve_id: str) -> bool:
        raise NotImplementedError("Task 7")

    def has_cwe(self, cwe_id: str) -> bool:
        raise NotImplementedError("Task 7")

    def has_attack(self, technique_id: str) -> bool:
        raise NotImplementedError("Task 7")

    def kev(self, cve_id: str) -> bool | None:
        raise NotImplementedError("Task 7")

    def epss(self, cve_id: str) -> float | None:
        raise NotImplementedError("Task 7")

    def snapshot_age_days(self) -> float | None:
        raise NotImplementedError("Task 7")


class LocalIntel:
    """Intel backed by SQLite at ``settings.data_dir / "intel.db"``.

    Tables: ``cve(id PRIMARY KEY, published, cvss_vector, description)``,
    ``kev(id PRIMARY KEY, added)``, ``epss(id PRIMARY KEY, score, percentile, date)``,
    ``cwe(id PRIMARY KEY, name)``, ``attack(id PRIMARY KEY, name)``,
    ``meta(key PRIMARY KEY, value)``. A corrupt file raises ``IntelUnavailable``.
    """

    @classmethod
    def open(cls, path: Path) -> LocalIntel:
        """Open the database, creating the schema when the file or tables are missing."""
        raise NotImplementedError("Task 7")

    def has_cve(self, cve_id: str) -> bool:
        raise NotImplementedError("Task 7")

    def has_cwe(self, cwe_id: str) -> bool:
        raise NotImplementedError("Task 7")

    def has_attack(self, technique_id: str) -> bool:
        raise NotImplementedError("Task 7")

    def kev(self, cve_id: str) -> bool | None:
        raise NotImplementedError("Task 7")

    def epss(self, cve_id: str) -> float | None:
        raise NotImplementedError("Task 7")

    def snapshot_age_days(self) -> float | None:
        raise NotImplementedError("Task 7")
