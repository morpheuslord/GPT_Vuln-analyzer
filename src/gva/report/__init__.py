"""Report writers: JSON, SARIF, Markdown and HTML, looked up by format name.

``writers`` maps the format names ``json``, ``sarif``, ``markdown`` and ``html`` to their
writer classes; ``get_writer`` also accepts ``md`` for Markdown.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from gva.report.base import ReportWriter
from gva.report.html import HtmlWriter
from gva.report.json import JsonWriter
from gva.report.markdown import MarkdownWriter
from gva.report.sarif import SarifWriter

writers: dict[str, type[ReportWriter]] = {
    writer.format: writer for writer in (JsonWriter, SarifWriter, MarkdownWriter, HtmlWriter)
}


def get_writer(fmt: str) -> ReportWriter:
    """A writer instance for a format name (case-insensitive; ``md`` means ``markdown``).

    Unknown formats raise ``ConfigError`` listing the known ones.
    """
    raise NotImplementedError("Task 11")


__all__ = ["HtmlWriter", "JsonWriter", "MarkdownWriter", "ReportWriter", "SarifWriter", "get_writer", "writers"]
