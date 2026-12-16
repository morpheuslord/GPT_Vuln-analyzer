"""Groups records into "units of attacker action".

Records that share a community id, Zeek uid, signature plus source, or host, and that
sit within one time window of each other, become one ``ActionGroup``. Everything a group
reports is counted here in code.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from gva.tools.logs.records import LogRecord

KeyKind = Literal["community_id", "uid", "signature", "host", "src_dst", "overflow"]


class ActionGroup(BaseModel):
    group_id: str = ""
    key_kind: KeyKind
    key: str
    start_ts: float | None = None
    end_ts: float | None = None
    count: int = 0
    first_lines: list[int] = Field(default_factory=list)
    last_line: int = 0
    files: list[str] = Field(default_factory=list)
    signatures: list[str] = Field(default_factory=list)
    signature_ids: list[int] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    src_ips: list[str] = Field(default_factory=list)
    programs: list[str] = Field(default_factory=list)
    categories: dict[str, int] = Field(default_factory=dict)
    unseen: int = 0
    top_sev_hint: int | None = None
    success_after_failure: bool = False
    untimed: bool = False
    samples: list[str] = Field(default_factory=list)


class ActionGrouper:
    """Streams records in and keeps one open group per key until a gap closes it."""

    MAX_GROUPS = 50_000
    MAX_FIRST_LINES = 20
    MAX_LIST = 10
    MAX_SAMPLES = 5
    SAMPLE_CHARS = 300

    def __init__(self, window_seconds: int) -> None:
        self.window = window_seconds
        self._open: dict[tuple[str, str], ActionGroup] = {}
        self._done: list[ActionGroup] = []
        self._opened = 0

    @staticmethod
    def key_for(record: LogRecord) -> tuple[KeyKind, str]:
        if record.community_id:
            return "community_id", record.community_id
        if record.uid:
            return "uid", record.uid
        if record.signature and record.kind == "eve_alert":
            return "signature", f"{record.signature}|{record.src_ip or '-'}"
        if record.kind == "syslog":
            return "host", record.host or "unknown"
        return "src_dst", f"{record.src_ip or '-'}>{record.dst_ip or '-'}"

    def add(self, record: LogRecord, category: str | None, known: bool = True, sample: str | None = None) -> None:
        """Add one record. ``category`` is the rule label (or None), ``known`` False for unseen templates.

        ``sample`` is the already-redacted text kept as an example of what the group saw.
        """
        kind, key = self.key_for(record)
        group = self._open.get((kind, key))
        if group is not None and record.ts is not None and group.end_ts is not None and record.ts - group.end_ts > self.window:
            self._done.append(self._open.pop((kind, key)))
            group = None
        if group is None:
            if self._opened >= self.MAX_GROUPS:
                kind, key = "overflow", "overflow"
                group = self._open.get((kind, key))
            if group is None:
                group = self._open[(kind, key)] = ActionGroup(key_kind=kind, key=key)
                self._opened += 1
        self._fold(group, record, category, known)
        if sample and len(group.samples) < self.MAX_SAMPLES:
            group.samples.append(sample[: self.SAMPLE_CHARS])

    def _fold(self, g: ActionGroup, r: LogRecord, category: str | None, known: bool) -> None:
        g.count += 1
        if len(g.first_lines) < self.MAX_FIRST_LINES:
            g.first_lines.append(r.line_no)
        g.last_line = r.line_no
        if r.ts is None:
            g.untimed = True
        else:
            g.start_ts = r.ts if g.start_ts is None else min(g.start_ts, r.ts)
            g.end_ts = r.ts if g.end_ts is None else max(g.end_ts, r.ts)
        self._remember(g.files, r.source_file, 5)
        self._remember(g.signatures, r.signature)
        if r.signature_id is not None and r.signature_id not in g.signature_ids and len(g.signature_ids) < self.MAX_LIST:
            g.signature_ids.append(r.signature_id)
        for host in (r.host, r.src_ip, r.dst_ip):
            self._remember(g.hosts, host)
        self._remember(g.src_ips, r.src_ip)
        self._remember(g.programs, r.program)
        if r.sev_hint is not None:
            g.top_sev_hint = r.sev_hint if g.top_sev_hint is None else min(g.top_sev_hint, r.sev_hint)
        if category:
            if category == "auth_success" and g.categories.get("auth_failure", 0) > 0:
                g.success_after_failure = True
            g.categories[category] = g.categories.get(category, 0) + 1
        elif r.kind == "syslog" and not known:
            g.unseen += 1

    def _remember(self, bucket: list[str], value: str | None, cap: int | None = None) -> None:
        if value and value not in bucket and len(bucket) < (cap or self.MAX_LIST):
            bucket.append(value)

    def groups(self) -> list[ActionGroup]:
        """All groups, numbered ``g1``, ``g2``... in time then key order."""
        everything = self._done + list(self._open.values())
        everything.sort(key=lambda g: (g.start_ts is None, g.start_ts or 0.0, g.key_kind, g.key))
        for n, group in enumerate(everything, 1):
            group.group_id = f"g{n}"
        return everything
