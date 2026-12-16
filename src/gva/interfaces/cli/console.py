"""Terminal output that cannot be hijacked by what a target sends back.

Every dynamic string (titles, subjects, banners) is ANSI-stripped through ``Normaliser`` and
printed as plain ``rich.text.Text`` with markup off, so ``[bold red]`` in a banner shows up
literally and escape sequences never reach the terminal.

Owned by Foundation Task 12.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gva.core.findings import Finding


class Console:
    """A thin wrapper around ``rich.console.Console`` for GVA's CLI output."""

    def __init__(self, no_color: bool = False, quiet: bool = False) -> None:
        """``no_color`` turns colour off; ``quiet`` suppresses everything except errors."""
        raise NotImplementedError("Task 12")

    def finding_table(self, findings: list[Finding]) -> None:
        """Print findings as a table: severity, state, origin, tool, subject, title."""
        raise NotImplementedError("Task 12")

    def message(self, text: str) -> None:
        """Print one line of plain text, literally."""
        raise NotImplementedError("Task 12")
