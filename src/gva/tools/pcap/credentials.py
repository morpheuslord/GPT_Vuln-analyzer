"""Finds cleartext credentials in captured payloads and blanks them out.

A hit records where a secret sits and how long it is, never the value. That is what lets
the rest of the tool treat hits as safe to show: there is nothing secret in them.
``mask_samples`` blanks every located secret out of the payload slices before anything is
stored, so stream previews and lookups can only ever show the masked bytes.

Patterns run over each direction of a conversation joined into one buffer, so a header
split across two TCP segments is still caught. Every quantifier is bounded and no two
neighbouring parts of a pattern can match the same text, so hostile payloads cannot make
the regex engine backtrack for long.
"""

from __future__ import annotations

import bisect
import re
from typing import Literal

from pydantic import BaseModel

from gva.tools.pcap.aggregates import PayloadSample

CredKind = Literal[
    "http_basic", "http_auth", "http_form", "http_token", "http_cookie", "url_userinfo",
    "ftp", "telnet", "pop3_imap", "smtp_auth",
]  # fmt: skip
MASK = b"[REDACTED-CRED]"


class CredentialHit(BaseModel):
    """Where one secret was seen. ``spans`` are (frame, start, end) byte offsets inside payload samples."""

    conv_id: str
    frame: int
    kind: CredKind
    username_present: bool
    secret_length: int
    spans: list[tuple[int, int, int]]
    # Session cookies and API tokens are masked but not reported as a cleartext-login finding.
    reportable: bool = True


class _Stream:
    """One direction of one conversation as a single buffer, with a map back to frames."""

    def __init__(self, samples: list[PayloadSample]) -> None:
        self.samples = samples
        self.data = b"".join(s.data for s in samples)
        self.starts: list[int] = []
        offset = 0
        for s in samples:
            self.starts.append(offset)
            offset += len(s.data)

    def locate(self, start: int, end: int) -> list[tuple[int, int, int]]:
        """Split a buffer range into per-frame (frame, start, end) pieces."""
        pieces: list[tuple[int, int, int]] = []
        i = max(0, bisect.bisect_right(self.starts, start) - 1)
        while i < len(self.samples) and self.starts[i] < end:
            base, sample = self.starts[i], self.samples[i]
            lo, hi = max(start, base), min(end, base + len(sample.data))
            if lo < hi:
                pieces.append((sample.frame, lo - base, hi - base))
            i += 1
        return pieces


class CredentialDetector:
    """Anchored per-protocol patterns, so the word "user" in a web page is not a credential."""

    SECRET_WORDS = rb"password|passwd|passphrase|pwd|pass"
    TOKEN_WORDS = rb"access_token|refresh_token|id_token|client_secret|api[_-]?key|apikey|secret|token|session_?id|auth"
    # (pattern, kind). The secret is always group 1. Token kinds are masked but not reported.
    STREAM_PATTERNS: tuple[tuple[re.Pattern[bytes], CredKind], ...] = (
        (
            re.compile(rb"(?im)^(?:proxy-)?authorization:[ \t]{0,16}basic[ \t]{1,16}([A-Za-z0-9+/=]{4,4096})"),
            "http_basic",
        ),
        (re.compile(rb"(?im)^(?:proxy-)?authorization:[ \t]{0,16}(?![ \t]|basic[ \t])([^\r\n]{1,4096})"), "http_auth"),
        (re.compile(rb"(?im)^(?:set-)?cookie:[ \t]{0,16}([^\r\n]{1,8192})"), "http_cookie"),
        (
            re.compile(
                rb"(?im)^(?:x-api-key|x-auth-token|x-access-token|api-key)[ \t]{0,16}:[ \t]{0,16}([^\r\n]{1,4096})"
            ),
            "http_token",
        ),
        (re.compile(rb"(?i)(?:^|[&?;\s])(?:" + SECRET_WORDS + rb")=([^&\s]{1,1024})"), "http_form"),
        (re.compile(rb"(?i)(?:^|[&?;\s])(?:" + TOKEN_WORDS + rb")=([^&\s\"']{1,1024})"), "http_token"),
        (
            re.compile(rb'(?i)"(?:' + SECRET_WORDS + rb')"[ \t]{0,16}:[ \t]{0,16}"((?:[^"\\\r\n]|\\.){1,1024})"'),
            "http_form",
        ),
        (
            re.compile(rb'(?i)"(?:' + TOKEN_WORDS + rb')"[ \t]{0,16}:[ \t]{0,16}"((?:[^"\\\r\n]|\\.){1,1024})"'),
            "http_token",
        ),
        (re.compile(rb"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,256}:([^/\s@]{1,256})@"), "url_userinfo"),
    )
    PASS_LINE = re.compile(rb"(?m)^PASS[ \t]+([^\r\n]{1,1024})")
    IMAP_LOGIN = re.compile(rb"(?im)^\S{1,64}[ \t]+LOGIN[ \t]+\S{1,256}[ \t]+([^\r\n]{1,1024})")
    SASL_INLINE = re.compile(
        rb"(?im)^(?:\S{1,64}[ \t]+)?AUTH(?:ENTICATE)?[ \t]+(?:PLAIN|LOGIN|XOAUTH2|OAUTHBEARER)"
        rb"[ \t]+([A-Za-z0-9+/=]{4,8192})"
    )
    # A SASL exchange whose secrets follow on later lines, each answering a server challenge.
    SASL_START = re.compile(
        rb"(?im)^(?:\S{1,64}[ \t]+)?AUTH(?:ENTICATE)?[ \t]+[A-Z0-9_-]{1,32}(?:[ \t]+\S{1,8192})?[ \t]*\r?$"
    )
    SASL_CHALLENGE = re.compile(rb"^(?:334[ \t]|\+[ \t]|\+\r?$)")
    FORM_USER = re.compile(rb"(?i)(?:^|[&?\s])(?:username|user|login|email)=[^&\s]")
    USER_LINE = re.compile(rb"(?m)^USER[ \t]+\S")
    TELNET_PROMPT = re.compile(rb"password:?\s*$", re.IGNORECASE)
    TELNET_SECRET_MAX = 256
    MAIL_SERVICES = ("smtp", "imap", "pop3")
    UNREPORTED: frozenset[str] = frozenset({"http_cookie", "http_token"})

    def scan(self, samples: list[PayloadSample], services: dict[str, str | None]) -> list[CredentialHit]:
        """Return one hit per located secret, ordered by conversation and frame."""
        by_stream: dict[tuple[str, str], list[PayloadSample]] = {}
        for sample in samples:
            by_stream.setdefault((sample.conv_id, sample.direction), []).append(sample)
        hits: list[CredentialHit] = []
        for (conv_id, direction), chunk in by_stream.items():
            stream = _Stream(chunk)
            user_known = direction == "c2s" and bool(
                self.USER_LINE.search(stream.data) or self.FORM_USER.search(stream.data)
            )
            hits.extend(self._stream_hits(conv_id, stream, services.get(conv_id), direction, user_known))
        hits.extend(self._dialogue_hits(samples, services))
        return sorted(hits, key=lambda h: (h.conv_id, h.frame))

    def mask_samples(self, samples: list[PayloadSample], hits: list[CredentialHit]) -> list[PayloadSample]:
        """Copies of ``samples`` with every located secret replaced by a marker."""
        spots: dict[tuple[str, int], list[tuple[int, int]]] = {}
        for hit in hits:
            for frame, start, end in hit.spans:
                spots.setdefault((hit.conv_id, frame), []).append((start, end))
        out = []
        for sample in samples:
            ranges = spots.get((sample.conv_id, sample.frame))
            out.append(sample.model_copy(update={"data": self.mask(sample.data, ranges)}) if ranges else sample)
        return out

    @staticmethod
    def mask(data: bytes, ranges: list[tuple[int, int]]) -> bytes:
        """Replace each byte range with the marker. Overlapping ranges are merged first."""
        merged: list[list[int]] = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        for start, end in reversed(merged):
            data = data[:start] + MASK + data[end:]
        return data

    def _stream_hits(
        self, conv_id: str, stream: _Stream, service: str | None, direction: str, user_known: bool
    ) -> list[CredentialHit]:
        """Secrets that a single pattern can find in one direction of a conversation."""
        found: list[tuple[CredKind, re.Match[bytes]]] = [
            (kind, match) for pattern, kind in self.STREAM_PATTERNS for match in pattern.finditer(stream.data)
        ]
        if direction == "c2s":
            if service in ("ftp", "pop3", "imap"):
                kind: CredKind = "ftp" if service == "ftp" else "pop3_imap"
                found.extend((kind, m) for m in self.PASS_LINE.finditer(stream.data))
            if service == "imap":
                found.extend(("pop3_imap", m) for m in self.IMAP_LOGIN.finditer(stream.data))
            if service in self.MAIL_SERVICES:
                sasl: CredKind = "smtp_auth" if service == "smtp" else "pop3_imap"
                found.extend((sasl, m) for m in self.SASL_INLINE.finditer(stream.data))
        hits = []
        for kind, match in found:
            spans = stream.locate(match.start(1), match.end(1))
            if not spans:
                continue
            hits.append(
                CredentialHit(
                    conv_id=conv_id,
                    frame=spans[0][0],
                    kind=kind,
                    username_present=kind in ("http_basic", "url_userinfo") or user_known,
                    secret_length=match.end(1) - match.start(1),
                    spans=spans,
                    reportable=kind not in self.UNREPORTED,
                )
            )
        return hits

    def _dialogue_hits(self, samples: list[PayloadSample], services: dict[str, str | None]) -> list[CredentialHit]:
        """Secrets typed in answer to a server prompt: telnet passwords and multi-step SASL logins.

        Telnet clients often send one keystroke per packet, so everything after a password
        prompt is masked until the end of the line (at most ``TELNET_SECRET_MAX`` bytes).
        """
        hits: list[CredentialHit] = []
        telnet: dict[str, int] = {}  # conversation -> bytes masked since the prompt
        sasl_started: set[str] = set()
        sasl_challenged: set[str] = set()
        for sample in samples:
            conv, service = sample.conv_id, services.get(sample.conv_id)
            if sample.direction == "s2c":
                if service == "telnet" and self.TELNET_PROMPT.search(sample.data.rstrip(b"\x00\r\n ")):
                    telnet[conv] = 0
                if conv in sasl_started and self.SASL_CHALLENGE.match(sample.data):
                    sasl_challenged.add(conv)
                else:
                    sasl_challenged.discard(conv)
                continue
            if service in self.MAIL_SERVICES and self.SASL_START.search(sample.data):
                sasl_started.add(conv)
                continue
            if conv in sasl_challenged:
                line = sample.data.split(b"\n", 1)[0].rstrip(b"\r")
                if line and line != b"*":  # "*" cancels the exchange
                    hits.append(self._whole(sample, "smtp_auth" if service == "smtp" else "pop3_imap", len(line)))
                sasl_challenged.discard(conv)
                continue
            if conv in telnet:
                text = sample.data.rstrip(b"\x00")
                ends = [i for i in (text.find(b"\r"), text.find(b"\n")) if i >= 0]
                length = min([len(text), self.TELNET_SECRET_MAX - telnet[conv], *ends])
                if length > 0:
                    hits.append(self._whole(sample, "telnet", length))
                    telnet[conv] += length
                if ends or telnet[conv] >= self.TELNET_SECRET_MAX:
                    del telnet[conv]
        return hits

    @staticmethod
    def _whole(sample: PayloadSample, kind: CredKind, length: int) -> CredentialHit:
        """A hit covering the first ``length`` bytes of one sample."""
        return CredentialHit(
            conv_id=sample.conv_id, frame=sample.frame, kind=kind, username_present=True,
            secret_length=length, spans=[(sample.frame, 0, length)],
        )  # fmt: skip
