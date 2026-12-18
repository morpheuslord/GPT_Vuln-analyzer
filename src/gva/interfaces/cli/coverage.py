"""The "What was analysed" block printed after ``gva scan``, ``gva run`` and ``gva ingest``.

Flags beat settings: ``--coverage`` / ``--no-coverage`` override ``[settings.coverage].show``
for one run, and ``--quiet`` hides the block. Sample lines appear when
``[settings.coverage].sample_lines`` is above 0, or with ``-v`` (then up to five).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated

import typer

from gva.core.evidence import COVERAGE_SAMPLE_LIMIT
from gva.report import coverage as cov

if TYPE_CHECKING:
    from gva.core.results import RunResult
    from gva.interfaces.cli.console import Console
    from gva.settings import Settings

CoverageOption = Annotated[
    bool | None,
    typer.Option(
        "--coverage/--no-coverage",
        help="Show what each tool analysed after the findings (default: [settings.coverage].show).",
    ),
]


@dataclass(frozen=True)
class CoveragePrinter:
    """Prints the block for each report of a run, or "No findings in ..." when nothing was found."""

    show: bool = True
    samples: int = 0

    @classmethod
    def from_settings(
        cls, settings: Settings | None, *, flag: bool | None = None, verbose: bool = False, quiet: bool = False
    ) -> CoveragePrinter:
        conf = getattr(settings, "coverage", None)
        show = flag if flag is not None else bool(getattr(conf, "show", True))
        samples = int(getattr(conf, "sample_lines", 3))
        if verbose or bool(getattr(getattr(settings, "progress", None), "verbose", False)):
            samples = COVERAGE_SAMPLE_LIMIT
        return cls(show=show and not quiet, samples=samples)

    def print(self, console: Console, result: RunResult) -> None:
        """Print after the findings table. With no findings the block opens "No findings in ...".

        When the block is off, a run with no findings still says so in one line.
        """
        empty = not result.ledger.findings
        views = cov.views(result)
        if not self.show or not views:
            if empty:
                console.message("No findings.")
            return
        for view in views:
            for line in cov.text_block(view, self.samples, empty=empty):
                console.message(line)
