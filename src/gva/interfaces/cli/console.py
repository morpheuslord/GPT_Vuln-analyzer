"""Terminal output that cannot be hijacked by what a target sends back.

Every dynamic string (titles, subjects, banners) is ANSI-stripped through ``Normaliser`` and
printed as plain ``rich.text.Text`` with markup off, so ``[bold red]`` in a banner shows up
literally and escape sequences never reach the terminal.

Owned by Foundation Task 12.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from rich.console import Console as RichConsole
from rich.table import Table
from rich.text import Text

from gva.llm.quarantine import Normaliser

if TYPE_CHECKING:
    from gva.core.findings import Finding


class Console:
    """A thin wrapper around ``rich.console.Console`` for GVA's CLI output."""

    # Longest single string shown in a table cell or line.
    MAX_FIELD: ClassVar[int] = 2048

    SEVERITY_STYLES: ClassVar[dict[str, str]] = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "INFO": "dim",
    }

    def __init__(self, no_color: bool = False, quiet: bool = False) -> None:
        """``no_color`` turns colour off; ``quiet`` suppresses everything except errors."""
        # Markup, emoji and highlighting are all off: nothing a target sends may style the terminal.
        self._out = RichConsole(no_color=no_color, markup=False, emoji=False, highlight=False)
        self._err = RichConsole(stderr=True, no_color=no_color, markup=False, emoji=False, highlight=False)
        self._quiet = quiet
        self._normaliser = Normaliser(self.MAX_FIELD)

    def _plain(self, text: object, style: str = "") -> Text:
        """Turn any value into literal, escape-free text."""
        return Text(self._normaliser.normalise(str(text)).text, style=style)

    def finding_table(self, findings: list[Finding]) -> None:
        """Print findings as a table: severity, state, origin, tool, subject, title."""
        if self._quiet:
            return
        table = Table(show_lines=False)
        for column in ("Severity", "State", "Origin", "Tool", "Subject", "Title"):
            table.add_column(column, overflow="fold")
        for finding in findings:
            severity = finding.severity.name
            table.add_row(
                self._plain(severity, self.SEVERITY_STYLES.get(severity, "")),
                self._plain(finding.state.value),
                self._plain(finding.origin.value),
                self._plain(finding.tool),
                self._plain(finding.subject),
                self._plain(finding.title),
            )
        self._out.print(table)

    def message(self, text: str) -> None:
        """Print one line of plain text, literally."""
        if not self._quiet:
            self._out.print(self._plain(text))

    def error(self, text: str) -> None:
        """Print one line of plain text to stderr. Shown even in quiet mode."""
        self._err.print(self._plain(text, "bold red"))
