"""Mask secrets that turn up inside log records before they are stored or shown to anyone.

Logs routinely carry things they should not: access key IDs, session tokens, bearer headers,
passwords in query strings, private keys pasted into a config change. ``SecretMasker`` replaces
the secret part with ``REDACTED`` and keeps the rest of the line, so parsers and fingerprints
still see the same shape. It runs before the event store, before the automapping prompt and
before the evidence pack.

Every pattern is bounded and anchored on a word boundary or a fixed prefix, so a hostile line
cannot make the masker itself slow.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

REDACTED = "REDACTED"
_SENSITIVE_WORDS = r"password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key[_-]?secret|client[_-]?secret"


class SecretMasker:
    """Replaces secrets in text and in parsed record fields with ``REDACTED``."""

    # (pattern, group to replace). Group 0 means the whole match.
    PATTERNS: ClassVar[tuple[tuple[re.Pattern[str], int], ...]] = (
        # AWS access key IDs (long-term AKIA, temporary ASIA).
        (re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b"), 1),
        # AWS secret access keys and session tokens named as such.
        (
            re.compile(
                r"(?i)\b(?:aws_secret_access_key|secretaccesskey|aws_session_token|sessiontoken)"
                r"[\"']?\s{0,5}[:=]\s{0,5}[\"']?([A-Za-z0-9/+=]{16,4096})"
            ),
            1,
        ),
        # Authorization headers.
        (re.compile(r"(?i)\b(?:bearer|basic)\s{1,5}([A-Za-z0-9._~+/=-]{8,4096})"), 1),
        # JSON web tokens anywhere.
        (re.compile(r"\b(eyJ[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,8192}\.[A-Za-z0-9_-]{0,4096})"), 1),
        # Azure storage keys and SAS signatures.
        (re.compile(r"(?i)\b(?:accountkey|sharedaccesssignature)=([^;\s\"'&]{1,1024})"), 1),
        (re.compile(r"(?i)[?&]sig=([^&\s\"']{1,1024})"), 1),
        # GCP service-account JSON.
        (re.compile(r"\"private_key\"\s{0,5}:\s{0,5}\"([^\"]{1,16384})\""), 1),
        # password=..., "token": "...", api_key: ... in key=value, JSON and YAML forms.
        (
            re.compile(
                r"(?i)(?:" + _SENSITIVE_WORDS + r")[\"']?\s{0,5}[:=]\s{0,5}[\"']?([^\s\"',;&}<>]{1,1024})"
            ),
            1,
        ),
    )
    SECRET_KEY = re.compile(r"(?i)(?:" + _SENSITIVE_WORDS + r"|accountkey|sharedaccesssignature|private_?key|^sig$)")
    # Keys whose values look secret by name but are not (CloudTrail's tokenCode is an MFA flag,
    # eventName values like GetSessionToken are operation names).
    NOT_SECRET_KEYS: ClassVar[frozenset[str]] = frozenset(
        {"eventname", "eventsource", "operationname", "methodname", "tokentype", "tokenissuancetype"}
    )
    PEM_BEGIN = "-----BEGIN "
    PEM_END = "-----END "
    MAX_DEPTH = 64

    def mask(self, text: str) -> tuple[str, int]:
        """Return the masked text and how many secrets were replaced."""
        text, count = self._mask_pem(text)
        for pattern, group in self.PATTERNS:
            text, found = self._replace(pattern, group, text)
            count += found
        return text, count

    def mask_text(self, text: str) -> str:
        return self.mask(text)[0]

    def mask_fields(self, value: Any, key: str = "", depth: int = 0) -> Any:
        """Mask a parsed record: values under secret-looking keys go entirely, strings are scanned."""
        if depth > self.MAX_DEPTH:
            return REDACTED
        if isinstance(value, dict):
            return {k: self.mask_fields(v, str(k), depth + 1) for k, v in value.items()}
        if isinstance(value, list):
            return [self.mask_fields(item, key, depth + 1) for item in value]
        if isinstance(value, str):
            if self.secret_key(key) and value:
                return REDACTED
            return self.mask_text(value)
        return value

    def secret_key(self, key: str) -> bool:
        lowered = key.lower()
        if lowered in self.NOT_SECRET_KEYS:
            return False
        return bool(self.SECRET_KEY.search(lowered))

    @staticmethod
    def _replace(pattern: re.Pattern[str], group: int, text: str) -> tuple[str, int]:
        count = 0

        def swap(match: re.Match[str]) -> str:
            nonlocal count
            if not match.group(group) or match.group(group) == REDACTED:
                return match.group(0)
            count += 1
            whole = match.group(0)
            start, end = match.start(group) - match.start(0), match.end(group) - match.start(0)
            return whole[:start] + REDACTED + whole[end:]

        return pattern.sub(swap, text), count

    def _mask_pem(self, text: str) -> tuple[str, int]:
        """Cut out every ``-----BEGIN ... PRIVATE KEY-----`` block, scanning forward only."""
        if self.PEM_BEGIN not in text:
            return text, 0
        out: list[str] = []
        position, count = 0, 0
        while True:
            start = text.find(self.PEM_BEGIN, position)
            if start < 0:
                break
            header_end = text.find("-----", start + len(self.PEM_BEGIN))
            if header_end < 0 or "PRIVATE KEY" not in text[start:header_end]:
                out.append(text[position : start + len(self.PEM_BEGIN)])
                position = start + len(self.PEM_BEGIN)
                continue
            end = text.find(self.PEM_END, header_end + 5)
            stop = text.find("-----", end + len(self.PEM_END)) + 5 if end >= 0 else -1
            out.append(text[position:start])
            out.append(f"-----BEGIN PRIVATE KEY-----{REDACTED}-----END PRIVATE KEY-----")
            count += 1
            if end < 0 or stop < 5:
                position = len(text)  # an unterminated key: drop everything after it
                break
            position = stop
        out.append(text[position:])
        return "".join(out), count
