"""Report writers: JSON, SARIF, Markdown and HTML, looked up by format name.

``writers`` maps the format names ``json``, ``sarif``, ``markdown`` and ``html`` to their
writer classes; ``get_writer`` also accepts ``md`` for Markdown.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from gva.errors import ConfigError
from gva.report.base import ReportWriter
from gva.report.html import HtmlWriter
from gva.report.json import JsonWriter
from gva.report.markdown import MarkdownWriter
from gva.report.sarif import SarifWriter

writers: dict[str, type[ReportWriter]] = {
    writer.format: writer for writer in (JsonWriter, SarifWriter, MarkdownWriter, HtmlWriter)
}


def get_writer(fmt: str, *, coverage: bool | None = None) -> ReportWriter:
    """A writer instance for a format name (case-insensitive; ``md`` means ``markdown``).

    ``coverage`` turns the "What was analysed" section on or off; None (the default) follows
    ``[settings.coverage].in_reports``.
    Unknown formats raise ``ConfigError`` listing the known ones.
    """
    key = fmt.strip().lower()
    key = "markdown" if key == "md" else key
    if key not in writers:
        raise ConfigError(f"unknown report format {fmt!r}; choose one of: {', '.join(sorted(writers))}")
    return writers[key](coverage=coverage)


__all__ = ["HtmlWriter", "JsonWriter", "MarkdownWriter", "ReportWriter", "SarifWriter", "get_writer", "writers"]
