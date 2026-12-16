"""The versioned standards table: deprecated-advice deny-list, known RFCs and known headers.

Claim validators use it to stop a model recommending things like enabling TLS 1.0, RC4,
``X-XSS-Protection: 1`` or ``alg: none``. A deny rule only fires when a recommending verb
(enable, use, allow, set, add, keep, prefer, configure, support, switch to) appears within
six words before the pattern, so "disable TLS 1.0" is fine.

Owned by Foundation Task 7. The table itself is ``gva/data/standards.toml``.
"""

from __future__ import annotations

from pathlib import Path


class Standards:
    """The loaded standards table."""

    version: str

    @classmethod
    def load(cls, path: Path | None = None) -> Standards:
        """Load the table. ``None`` reads the bundled ``gva/data/standards.toml`` via ``importlib.resources``."""
        raise NotImplementedError("Task 7")

    def deprecated_advice(self, text: str) -> list[str]:
        """IDs of the deny rules that ``text`` recommends (for example ``["TLS-OLD", "XXSS"]``)."""
        raise NotImplementedError("Task 7")

    def known_rfc(self, number: int) -> bool:
        """True when the RFC is on the allow-list."""
        raise NotImplementedError("Task 7")

    def known_header(self, name: str) -> bool:
        """True when the HTTP header name (case-insensitive) is on the allow-list."""
        raise NotImplementedError("Task 7")
