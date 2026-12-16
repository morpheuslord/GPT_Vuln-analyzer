"""Finds log files, reads them under hard caps and folds every line into a ``LogScan``.

This is the only code in the logs tool that touches the file system. Secrets are
redacted before a message reaches the template miner, so they never end up in a pattern,
an example or a group sample.
"""

from __future__ import annotations

import gzip
import os
import re
from collections.abc import Iterator
from datetime import date, datetime
from pathlib import Path
from typing import IO

from pydantic import BaseModel, Field

from gva.errors import GVAError
from gva.tools.logs.grouping import ActionGrouper
from gva.tools.logs.inputs import LogsInput
from gva.tools.logs.parsers import ParserSelector
from gva.tools.logs.records import LogRecord
from gva.tools.logs.templates import Template, TemplateCache, TemplateClassifier, TemplateMiner


class LogsError(GVAError):
    """The path is missing or holds nothing readable."""


class LabelledTemplate(BaseModel):
    template: Template
    category: str | None = None
    label_source: str | None = None


class LogScan(BaseModel):
    """Everything counted over the input, ready to store in a ``RawObservation``."""

    as_of: date
    lines: int = 0
    records: int = 0
    malformed: int = 0
    truncated_lines: int = 0
    files: list[str] = Field(default_factory=list)
    format_mix: dict[str, int] = Field(default_factory=dict)
    templates: list[LabelledTemplate] = Field(default_factory=list)
    groups: list[dict[str, object]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    complete: bool = True


class LogRedactor:
    """Masks credential-looking text. It errs on the side of hiding too much."""

    PATTERNS = (
        re.compile(r"(?i)\b(password|passwd|pwd|passphrase|token|secret|api[_-]?key|apikey|access[_-]?key)(\s*[=:]\s*)\S+"),
        re.compile(r"(?i)\b(authorization)(\s*:\s*)(?:basic|bearer)?\s*\S+"),
        re.compile(r"(?i)\b(basic|bearer)(\s+)[A-Za-z0-9+/=._~-]{8,}"),
        re.compile(r"(?s)(-----BEGIN [A-Z ]*PRIVATE KEY-----)()(?:.*?-----END [A-Z ]*PRIVATE KEY-----|.*$)"),
    )

    def redact(self, text: str) -> str:
        for pattern in self.PATTERNS:
            text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
        return text


class LogCollector:
    """Reads a file or folder and returns a ``LogScan``."""

    def __init__(self, inputs: LogsInput, now: datetime) -> None:
        self.inputs = inputs
        self.now = now
        self.redactor = LogRedactor()
        self.classifier = TemplateClassifier()
        self.cache = TemplateCache(inputs.template_cache, self.classifier)
        self.miner = TemplateMiner()
        self.grouper = ActionGrouper(inputs.window_seconds)
        self.scan = LogScan(as_of=now.date())
        self._bytes = 0
        self._stopped = False
        self._memo: dict[str, tuple[str | None, str | None]] = {}

    def run(self) -> LogScan:
        self.cache.load()
        for path in self._discover():
            self._read_file(path)
            if self._stopped:
                break
        self._finish()
        return self.scan

    def _discover(self) -> list[Path]:
        root = self.inputs.path
        if not root.exists():
            raise LogsError(f"no such file or folder: {root}")
        if root.is_file():
            return [root]
        found: list[Path] = []
        for current, dirs, names in os.walk(root, followlinks=False):
            here = Path(current)
            for d in list(dirs):
                if (here / d).is_symlink():
                    dirs.remove(d)
                    self._warn(f"skipped symlinked folder {d}")
            dirs.sort()
            for name in sorted(names):
                p = here / name
                if p.is_symlink():
                    self._warn(f"skipped symlinked file {name}")
                elif len(found) >= self.inputs.max_files:
                    self._cap(f"max_files ({self.inputs.max_files}) reached; remaining files were not read")
                    return found
                else:
                    found.append(p)
        return found

    def _warn(self, text: str) -> None:
        if len(self.scan.warnings) < 50:
            self.scan.warnings.append(text)

    def _cap(self, text: str) -> None:
        self.scan.complete = False
        self._warn(text)

    def _open(self, path: Path) -> IO[str]:
        opener = gzip.open if path.suffix == ".gz" else open
        return opener(path, "rt", encoding="utf-8", errors="replace")  # type: ignore[no-any-return,call-overload]

    def _lines(self, handle: IO[str]) -> Iterator[str]:
        """Yield lines, cutting any line past the limit and discarding the rest of it."""
        limit = self.inputs.max_line_bytes
        while True:
            chunk = handle.readline(limit + 1)
            if not chunk:
                return
            if len(chunk) > limit and not chunk.endswith("\n"):
                while True:  # drop the remainder of an overlong line without keeping it
                    rest = handle.readline(1 << 16)
                    if not rest or rest.endswith("\n"):
                        break
            yield chunk

    def _read_file(self, path: Path) -> None:
        """Fold one file in. A cap sets ``_stopped`` so the caller reads no further files."""
        selector = ParserSelector(self.inputs.format, self.inputs.max_line_bytes, self.now.year)
        try:
            handle = self._open(path)
        except OSError as exc:
            self._warn(f"could not open {path.name}: {exc.strerror or exc}")
            return
        self.scan.files.append(path.name)
        try:
            with handle:
                for record in selector.parse_stream(self._counted(handle), path.name):
                    self._fold(record)
        except (OSError, EOFError, UnicodeError, gzip.BadGzipFile) as exc:
            self._warn(f"{path.name} ended early: {type(exc).__name__}")
            self.scan.complete = False

    def _counted(self, handle: IO[str]) -> Iterator[str]:
        for line in self._lines(handle):
            self.scan.lines += 1
            self._bytes += len(line)
            if self.scan.lines > self.inputs.max_lines:
                self.scan.lines -= 1
                self._cap(f"max_lines ({self.inputs.max_lines}) reached; later lines were not read")
                self._stopped = True
                return
            if self._bytes > self.inputs.max_bytes:
                self._cap(f"max_bytes ({self.inputs.max_bytes}) reached; later data was not read")
                self._stopped = True
                return
            yield line

    def _fold(self, record: LogRecord) -> None:
        self.scan.records += 1
        self.scan.format_mix[record.kind] = self.scan.format_mix.get(record.kind, 0) + 1
        self.scan.malformed += record.malformed
        self.scan.truncated_lines += record.truncated
        category: str | None = None
        known = True
        sample: str | None = None
        if record.kind == "syslog":
            record.message = self.redactor.redact(record.message)
            index = self.miner.add(record.message, record.line_no)
            category, known = self._label(self.miner.pattern(index))
            sample = record.message
        elif record.signature:
            sample = record.signature
        self.grouper.add(record, category, known, sample)

    def _label(self, pattern: str) -> tuple[str | None, bool]:
        """Rule category for a pattern (or None) and whether the template is known at all."""
        if pattern not in self._memo:
            rule = self.classifier.classify(pattern)
            cached = self.cache.known(TemplateMiner.template_id(pattern))
            self._memo[pattern] = (rule, rule or (cached.category if cached else None))
        rule, label = self._memo[pattern]
        return rule, label is not None

    def _finish(self) -> None:
        for t in self.miner.templates():
            rule = self.classifier.classify(t.pattern)
            cached = self.cache.known(t.template_id)
            t = t.model_copy(update={"examples": [self.redactor.redact(e) for e in t.examples]})
            if rule:
                self.scan.templates.append(LabelledTemplate(template=t, category=rule, label_source="rule"))
            elif cached:
                self.scan.templates.append(LabelledTemplate(template=t, category=cached.category, label_source=cached.source))
            else:
                self.scan.templates.append(LabelledTemplate(template=t))
        self.scan.groups = [g.model_dump(mode="json") for g in self.grouper.groups()]
        self.scan.warnings.extend(self.cache.warnings)
