"""Input model for the logs tool."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class LogsInput(BaseModel):
    """A log file or folder plus the caps used while reading it.

    The caps are bomb guards; when one is hit the report says it saw only part of the input.
    """

    path: Path = Field(json_schema_extra={"primary": True})
    format: Literal["auto", "syslog", "zeek", "eve"] = "auto"
    window_seconds: int = Field(default=300, gt=0)
    max_lines: int = Field(default=1_000_000, gt=0)
    max_line_bytes: int = Field(default=65_536, gt=0)
    max_bytes: int = Field(default=512 * 1024 * 1024, gt=0)
    max_files: int = Field(default=1000, gt=0)
    template_cache: Path | None = None
    suppression_file: Path | None = None
