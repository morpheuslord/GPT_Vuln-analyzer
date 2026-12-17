"""Input model for the pcap tool."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field


class PcapInput(BaseModel):
    """A capture file plus the safety caps used while reading it.

    The caps are bomb guards, not sampling: when one is hit the report says the
    aggregates cover only part of the capture.
    """

    path: Path = Field(json_schema_extra={"primary": True})
    max_bytes: int = Field(default=256 * 1024 * 1024, gt=0)
    max_packets: int = Field(default=2_000_000, gt=0)
    max_conversations: int = Field(default=50_000, gt=0)
    window_seconds: int = Field(default=60, gt=0)
