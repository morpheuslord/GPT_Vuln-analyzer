"""Typed whole-capture aggregates. Every number the LLM may quote comes from here."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Conversation(BaseModel):
    """One bidirectional flow, with frame indexes so evidence can be cited and fetched."""

    conv_id: str
    proto: str
    src: str
    sport: int | None = None
    dst: str
    dport: int | None = None
    packets: int = 0
    bytes: int = 0
    first_frame: int
    last_frame: int
    first_ts: float
    last_ts: float
    flags_seen: list[str] = Field(default_factory=list)
    service: str | None = None


class DnsQueryStat(BaseModel):
    """How often one name was asked for, and in which frame first."""

    name: str
    qtype: str
    count: int
    first_frame: int


class FanOut(BaseModel):
    """How widely one source reached out (saturates at the tracking cap)."""

    src: str
    hosts: int
    ports: int


class PayloadSample(BaseModel):
    """A slice of payload kept for stream lookup and credential detection. Never sent raw."""

    conv_id: str
    frame: int
    direction: Literal["c2s", "s2c"]
    data: bytes


class CaptureAggregates(BaseModel):
    """Everything counted over the whole capture, in one streaming pass."""

    packets: int = 0
    bytes: int = 0
    file_name: str = ""
    file_bytes: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    duration: float = 0.0
    proto_counts: dict[str, int] = Field(default_factory=dict)
    top_talkers: list[tuple[str, int]] = Field(default_factory=list)
    port_counts: dict[str, int] = Field(default_factory=dict)
    unique_ips: int = 0
    conversations: list[Conversation] = Field(default_factory=list)
    arp_bindings: dict[str, list[str]] = Field(default_factory=dict)
    arp_requests: int = 0
    arp_gratuitous: int = 0
    eapol_packets: int = 0
    dns_queries: list[DnsQueryStat] = Field(default_factory=list)
    fan_out: list[FanOut] = Field(default_factory=list)
    truncated: bool = False
    unparsed_packets: int = 0
    warnings: list[str] = Field(default_factory=list)
