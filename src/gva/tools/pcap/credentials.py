"""Finds cleartext credentials in captured payloads.

A hit records where a credential sits and how long it is, never the value. That is
what lets the rest of the tool treat hits as safe to show: there is nothing secret in
them. ``mask`` blanks the located bytes out of any payload text that is shown.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel

from gva.tools.pcap.aggregates import PayloadSample

CredKind = Literal["http_basic", "http_form", "ftp", "telnet", "pop3_imap", "smtp_auth"]
MASK = b"[REDACTED-CRED]"


class CredentialHit(BaseModel):
    conv_id: str
    frame: int
    kind: CredKind
    username_present: bool
    secret_length: int
    # Byte offsets of the secret inside that frame's payload sample (not the secret itself).
    span: tuple[int, int]


class CredentialDetector:
    """Anchored per-protocol patterns, so the word "user" in a web page is not a credential."""

    HTTP_BASIC = re.compile(rb"Authorization:[ \t]*Basic[ \t]+([A-Za-z0-9+/=]{4,})", re.IGNORECASE)
    HTTP_FORM = re.compile(rb"(?:^|[&?\s])(?:password|passwd|pwd|pass)=([^&\s]{1,256})", re.IGNORECASE)
    FORM_USER = re.compile(rb"(?:^|[&?\s])(?:username|user|login|email)=[^&\s]+", re.IGNORECASE)
    PASS_LINE = re.compile(rb"^PASS[ \t]+(\S{1,256})", re.MULTILINE)
    USER_LINE = re.compile(rb"^USER[ \t]+\S+", re.MULTILINE)
    IMAP_LOGIN = re.compile(rb"^\S+[ \t]+LOGIN[ \t]+\S+[ \t]+(\S{1,256})", re.MULTILINE | re.IGNORECASE)
    SMTP_AUTH = re.compile(rb"^AUTH[ \t]+(?:PLAIN|LOGIN)[ \t]+([A-Za-z0-9+/=]{4,})", re.MULTILINE | re.IGNORECASE)
    TELNET_PROMPT = re.compile(rb"password:?\s*$", re.IGNORECASE)
    TELNET_REPLY_MAX = 64
    POP_IMAP = ("pop3", "imap")

    def scan(self, samples: list[PayloadSample], services: dict[str, str | None]) -> list[CredentialHit]:
        """Look through payload samples (in frame order) and return one hit per credential."""
        hits: list[CredentialHit] = []
        user_seen = {s.conv_id for s in samples if s.direction == "c2s" and self._has_user(s.data)}
        prompted: set[str] = set()
        for sample in samples:
            service = services.get(sample.conv_id)
            if sample.direction == "s2c":
                if service == "telnet" and self.TELNET_PROMPT.search(sample.data.rstrip(b"\x00\r\n ")):
                    prompted.add(sample.conv_id)
                continue
            hits.extend(self._scan_client(sample, service, sample.conv_id in user_seen, prompted))
        return hits

    def mask(self, data: bytes, hits: list[CredentialHit]) -> bytes:
        """Replace each hit's span in ``data`` with a marker. Spans are applied last to first."""
        for hit in sorted(hits, key=lambda h: h.span[0], reverse=True):
            start, end = hit.span
            data = data[:start] + MASK + data[end:]
        return data

    def _has_user(self, data: bytes) -> bool:
        return bool(self.USER_LINE.search(data) or self.FORM_USER.search(data))

    def _scan_client(
        self, sample: PayloadSample, service: str | None, user_known: bool, prompted: set[str]
    ) -> list[CredentialHit]:
        data = sample.data
        found: list[tuple[CredKind, re.Match[bytes]]] = []
        for match in self.HTTP_BASIC.finditer(data):
            found.append(("http_basic", match))
        for match in self.HTTP_FORM.finditer(data):
            found.append(("http_form", match))
        if service in self.POP_IMAP or service == "ftp":
            kind: CredKind = "ftp" if service == "ftp" else "pop3_imap"
            found.extend((kind, m) for m in self.PASS_LINE.finditer(data))
            if service == "imap":
                found.extend(("pop3_imap", m) for m in self.IMAP_LOGIN.finditer(data))
        if service == "smtp":
            found.extend(("smtp_auth", m) for m in self.SMTP_AUTH.finditer(data))
        hits = [
            CredentialHit(
                conv_id=sample.conv_id,
                frame=sample.frame,
                kind=kind,
                username_present=kind == "http_basic" or user_known,
                secret_length=match.end(1) - match.start(1),
                span=(match.start(1), match.end(1)),
            )
            for kind, match in found
        ]
        if service == "telnet" and sample.conv_id in prompted and len(data.strip()) <= self.TELNET_REPLY_MAX:
            stripped = data.rstrip(b"\r\n\x00")
            if stripped:
                prompted.discard(sample.conv_id)
                hits.append(
                    CredentialHit(
                        conv_id=sample.conv_id, frame=sample.frame, kind="telnet", username_present=True,
                        secret_length=len(stripped), span=(0, len(stripped)),
                    )  # fmt: skip
                )
        return hits
