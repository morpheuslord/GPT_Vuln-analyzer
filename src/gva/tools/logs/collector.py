"""Finds log files, reads them under hard caps and folds every line into a ``LogScan``.

This is the only code in the logs tool that touches the file system. Secrets are
redacted before a message reaches the template miner, so they never end up in a pattern,
an example or a group sample.
"""

from __future__ import annotations

import gzip
import io
import os
import re
import zlib
from collections.abc import Iterator
from datetime import date, datetime
from pathlib import Path
from typing import IO

from pydantic import BaseModel, Field

from gva.core.progress_thread import ThreadProgress, ThreadTask
from gva.errors import GVAError
from gva.tools.coverage_words import sample_line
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
    # For the report's coverage: how much was read, over what time, and a few redacted example lines.
    chars_read: int = 0
    unrecognised: int = 0  # lines no parser understood (kept as raw syslog-like text)
    first_ts: float | None = None
    last_ts: float | None = None
    samples: list[str] = Field(default_factory=list)


class LogRedactor:
    """Masks credential-looking text. It errs on the side of hiding too much.

    Keys are matched anywhere (so ``access_token`` and ``db_password`` count), quoted or
    not, and the value may be quoted. Every quantifier is bounded so a hostile line cannot
    make a pattern backtrack for long.
    """

    KEYS = (
        r"password|passwd|pwd|passphrase|token|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
        r"|credentials?|session[_-]?id|cookie"
    )
    PATTERNS = (
        # key = value, key: value, "key": "value", key='value' (a value already redacted is left as it is)
        re.compile(
            rf"(?i)((?:{KEYS})[\"']?[ \t]{{0,8}}[=:][ \t]{{0,8}})(?!\[REDACTED\])"
            rf"(\"(?:[^\"\\]|\\.){{0,512}}\"|'[^']{{0,512}}'|[^\s,;&\"']{{1,512}})"
        ),
        # Authorization / Proxy-Authorization headers, any scheme
        re.compile(r"(?i)(authorization[ \t]{0,8}[:=][ \t]{0,8})((?:[a-z][\w-]{0,30}[ \t]{1,8})?[^\s,;]{1,2048})"),
        # A bare "Basic xxx" or "Bearer xxx" anywhere
        re.compile(r"(?i)(\b(?:basic|bearer)[ \t]{1,8})([A-Za-z0-9+/=._~-]{8,2048})"),
        # user:password@ inside a URL
        re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,256}:)([^/\s@]{1,256})(?=@)"),
        # PEM private keys, whole block (or to the end of the line when it is cut off)
        re.compile(r"(?s)(-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----)(.*?-----END [A-Z ]{0,40}PRIVATE KEY-----|.*$)"),
    )

    def redact(self, text: str) -> str:
        """Replace every secret value with ``[REDACTED]``, keeping the key so the line still reads."""
        for pattern in self.PATTERNS:
            text = pattern.sub(lambda m: f"{m.group(1)}[REDACTED]", text)
        return text


class LogCollector:
    """Reads a file or folder and returns a ``LogScan``."""

    MAX_DIRS = 10_000
    GZIP_MAGIC = b"\x1f\x8b"
    MAX_SAMPLES = 5

    def __init__(self, inputs: LogsInput, now: datetime, *, progress: ThreadProgress | None = None) -> None:
        self.inputs = inputs
        # Progress shows file names and counts; line text never leaves the collector this way.
        self.progress = progress or ThreadProgress()
        self._line_task: ThreadTask | None = None
        self._record_task: ThreadTask | None = None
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
        self._sample_kinds: set[tuple[str, str | None]] = set()

    def run(self) -> LogScan:
        """Read every file under the caps and fold every line in."""
        progress = self.progress
        self.cache.load()
        root = self.inputs.path
        progress.stage(f"logs: finding files in {root.name or root}", path=root.name or str(root))
        paths = self._discover()
        progress.stage(f"logs: reading {len(paths)} files", files=len(paths))
        with (
            progress.task("files", len(paths), "files") as files,
            progress.task("lines", None, "lines") as lines,
            progress.task("records", None, "records") as records,
        ):
            self._line_task, self._record_task = lines, records
            try:
                for path in paths:
                    self._read_file(path)
                    files.advance(item=path.name)
                    if self._stopped:
                        break
            finally:
                self._line_task = self._record_task = None
            lines.done(f"{self.scan.truncated_lines} cut short" if self.scan.truncated_lines else "")
            records.done(f"{self.scan.malformed} malformed" if self.scan.malformed else "")
        self._finish()
        return self.scan

    def _discover(self) -> list[Path]:
        """The files to read: the path itself, or the regular files under a folder.

        Inside a folder, symlinks (files and folders) are skipped so a link cannot pull in
        files from elsewhere or loop, and devices, pipes and sockets are skipped so nothing
        can block the read. A path given directly may be a symlink to a regular file.
        """
        root = self.inputs.path
        if not root.exists():
            raise LogsError(f"no such file or folder: {root.name or root}")
        if root.is_file():
            return [root]
        if not root.is_dir():
            raise LogsError(f"not a regular file or folder: {root.name or root}")
        found: list[Path] = []
        for dirs_seen, (current, dirs, names) in enumerate(os.walk(root, followlinks=False), start=1):
            if dirs_seen > self.MAX_DIRS:
                self._cap(f"more than {self.MAX_DIRS} folders; the rest were not searched")
                return found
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
                elif not p.is_file():
                    self._warn(f"skipped {name}: not a regular file")
                elif len(found) >= self.inputs.max_files:
                    self._cap(f"max_files ({self.inputs.max_files}) reached; remaining files were not read")
                    return found
                else:
                    found.append(p)
        return found

    def _warn(self, text: str) -> None:
        if len(self.scan.warnings) < 50:
            self.scan.warnings.append(text)
            self.progress.warning(f"logs: {text}")

    def _cap(self, text: str) -> None:
        self.scan.complete = False
        self._warn(text)

    def _text(self, raw: IO[bytes]) -> IO[str]:
        """Text view of an open file, decompressing when it starts with the gzip magic (whatever its name)."""
        compressed = raw.read(2) == self.GZIP_MAGIC
        raw.seek(0)
        binary: IO[bytes] | gzip.GzipFile = gzip.GzipFile(fileobj=raw, mode="rb") if compressed else raw
        return io.TextIOWrapper(binary, encoding="utf-8", errors="replace")

    def _lines(self, handle: IO[str]) -> Iterator[str]:
        """Yield lines under the line, byte and line-count caps.

        An overlong line is cut and the rest of it is skipped in bounded chunks. Skipped
        text still counts toward ``max_bytes``, so a gzip bomb that is one endless line
        stops at the cap instead of being decompressed to the end.
        """
        limit = self.inputs.max_line_bytes
        while not self._stopped:
            chunk = handle.readline(limit + 1)
            if not chunk:
                return
            if not self._count_bytes(len(chunk)):
                return
            if len(chunk) > limit and not chunk.endswith("\n"):
                while True:  # drop the remainder of an overlong line without keeping it
                    rest = handle.readline(1 << 16)
                    if not rest or not self._count_bytes(len(rest)):
                        break
                    if rest.endswith("\n"):
                        break
                if self._stopped:
                    return
            self.scan.lines += 1
            if self.scan.lines > self.inputs.max_lines:
                self.scan.lines -= 1
                self._stop(f"max_lines ({self.inputs.max_lines}) reached; later lines were not read")
                return
            if self._line_task is not None:
                self._line_task.set(self.scan.lines)
            yield chunk

    def _count_bytes(self, n: int) -> bool:
        """Add ``n`` characters to the running total; False (and stop) once past ``max_bytes``."""
        self._bytes += n
        if self._bytes > self.inputs.max_bytes:
            self._stop(f"max_bytes ({self.inputs.max_bytes}) reached; later data was not read")
            return False
        return True

    def _stop(self, text: str) -> None:
        self._cap(text)
        self._stopped = True

    def _read_file(self, path: Path) -> None:
        """Fold one file in. A cap sets ``_stopped`` so the caller reads no further files."""
        selector = ParserSelector(self.inputs.format, self.inputs.max_line_bytes, self.now.year)
        try:
            raw = path.open("rb")
        except OSError as exc:
            self._warn(f"could not open {path.name}: {exc.strerror or type(exc).__name__}")
            return
        self.scan.files.append(path.name)
        with raw:  # a GzipFile never closes the file it wraps, so close it here
            try:
                with self._text(raw) as handle:
                    for record in selector.parse_stream(self._lines(handle), path.name):
                        self._fold(record)
            except (OSError, EOFError, UnicodeError, zlib.error) as exc:  # BadGzipFile is an OSError
                self._warn(f"{path.name} ended early: {type(exc).__name__}")
                self.scan.complete = False

    def _fold(self, record: LogRecord) -> None:
        self.scan.records += 1
        if self._record_task is not None:
            self._record_task.set(self.scan.records)
        self.scan.format_mix[record.kind] = self.scan.format_mix.get(record.kind, 0) + 1
        self.scan.malformed += record.malformed
        self.scan.truncated_lines += record.truncated
        self.scan.unrecognised += record.malformed and not record.truncated and record.program is None
        if record.ts is not None and record.ts > 0:
            self.scan.first_ts = record.ts if self.scan.first_ts is None else min(self.scan.first_ts, record.ts)
            self.scan.last_ts = record.ts if self.scan.last_ts is None else max(self.scan.last_ts, record.ts)
        category: str | None = None
        known = True
        sample: str | None = None
        if record.kind == "syslog":
            record.message = self.redactor.redact(record.message)
            index = self.miner.add(record.message, record.line_no)
            category, known = self._label(self.miner.pattern(index))
            sample = record.message
        elif record.signature:
            sample = self.redactor.redact(record.signature)
        self._keep_sample(record)
        self.grouper.add(record, category, known, sample)

    def _keep_sample(self, record: LogRecord) -> None:
        """Keep one short, redacted example per kind of record (format and program), up to ``MAX_SAMPLES``.

        Built from parsed fields after redaction; the samples are shown to people and never sent to a model.
        """
        key = (record.kind, record.program)
        if len(self.scan.samples) >= self.MAX_SAMPLES or key in self._sample_kinds:
            return
        self._sample_kinds.add(key)
        if record.kind == "syslog":
            head = " ".join(p for p in (record.host, f"{record.program}:" if record.program else None) if p)
            text = f"{head} {record.message}" if head else record.message
        else:
            ends = f"{record.src_ip or '?'}:{record.src_port or '-'} -> {record.dst_ip or '?'}:{record.dst_port or '-'}"
            text = f"{record.kind} {record.proto or ''} {ends} {record.signature or record.program or ''}"
        self.scan.samples.append(sample_line(f"{record.source_file}:{record.line_no} {self.redactor.redact(text)}"))

    def _label(self, pattern: str) -> tuple[str | None, bool]:
        """Rule category for a pattern (or None) and whether the template is known at all."""
        if pattern not in self._memo:
            rule = self.classifier.classify(pattern)
            cached = self.cache.known(TemplateMiner.template_id(pattern))
            self._memo[pattern] = (rule, rule or (cached.category if cached else None))
        rule, label = self._memo[pattern]
        return rule, label is not None

    def _finish(self) -> None:
        self.scan.chars_read = self._bytes
        templates = self.miner.templates()
        self.progress.stage(f"logs: evaluating rules on {len(templates)} templates", templates=len(templates))
        labelled = 0
        with self.progress.task("templates", len(templates), "templates") as task:
            for t in templates:
                rule = self.classifier.classify(t.pattern)
                cached = self.cache.known(t.template_id)
                t = t.model_copy(update={"examples": [self.redactor.redact(e) for e in t.examples]})
                if rule:
                    self.scan.templates.append(LabelledTemplate(template=t, category=rule, label_source="rule"))
                elif cached:
                    self.scan.templates.append(
                        LabelledTemplate(template=t, category=cached.category, label_source=cached.source)
                    )
                else:
                    self.scan.templates.append(LabelledTemplate(template=t))
                labelled += bool(rule or cached)
                task.advance()
            task.done(f"{labelled} labelled")
        self.progress.stage("logs: grouping actions")
        self.scan.groups = [g.model_dump(mode="json") for g in self.grouper.groups()]
        self.scan.warnings.extend(self.cache.warnings)
        for text in self.cache.warnings:
            self.progress.warning(f"logs: {text}")
