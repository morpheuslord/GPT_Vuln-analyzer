"""One parsed log line, whatever format it came from."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

FieldValue = str | int | float | bool | None


class LogRecord(BaseModel):
    """The few fields grouping and severity need, plus the rest as flat strings.

    Text here is raw and attacker-controlled. Only quarantine makes it safe for a model.
    """

    line_no: int
    source_file: str
    kind: Literal["syslog", "zeek", "eve_alert", "eve_other"]
    ts: float | None = None
    host: str | None = None
    program: str | None = None
    message: str = ""
    fields: dict[str, FieldValue] = Field(default_factory=dict)
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    proto: str | None = None
    community_id: str | None = None
    uid: str | None = None
    signature: str | None = None
    signature_id: int | None = None
    sev_hint: int | None = None
    malformed: bool = False
    truncated: bool = False
