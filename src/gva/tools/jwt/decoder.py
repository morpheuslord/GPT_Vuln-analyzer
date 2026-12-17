"""Strict JWT decoding, done in code only (never by a model).

Ported from the v2 ``components/jwt.py``. Differences: Base64url is strict, expired tokens
still decode (v2 swallowed them), ``alg`` comes from the header instead of being forced to
HS256, and hostile JSON (duplicate keys, deep nesting, huge numbers) is refused.

Decoding is all this module does. It never verifies, forges or re-signs a token and never
tries to guess the signing secret: GVA triages tokens, it does not attack them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from collections.abc import Iterable
from typing import Any

from gva.errors import GVAError
from gva.tools.jwt.models import MAX_TOKEN_CHARS, DecodedToken

_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
# A compact JWS or JWE carried inside a claim or header (refresh tokens, nested tokens). Its text is
# replaced during decoding, so no raw token reaches an observation, a report or a model.
NESTED_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*){2,4}")
NESTED_PLACEHOLDER = "[embedded token removed]"


class JwtDecodeError(GVAError):
    """The token is not a well-formed JWS or JWE. ``code`` is a short machine-readable reason."""

    def __init__(self, code: str, message: str | None = None) -> None:
        super().__init__(message or code)
        self.code = code


class JwtDecoder:
    """Turns a compact token into a ``DecodedToken`` or raises ``JwtDecodeError``."""

    MAX_DEPTH = 16
    MAX_INT_DIGITS = 20

    def decode(self, token: str) -> DecodedToken:
        """Decode header and payload. Does not verify anything."""
        if len(token) > MAX_TOKEN_CHARS:
            raise JwtDecodeError("too_large")
        parts = token.split(".")
        if len(parts) not in (3, 5):
            raise JwtDecodeError("not_three_or_five_segments")
        raw = [self._b64url(part) for part in parts]
        header = self._json(raw[0], "header_not_json")
        if not isinstance(header, dict):
            raise JwtDecodeError("header_not_json", "the header is not a JSON object")
        fingerprint = hashlib.sha256(".".join(parts[:2] if len(parts) == 3 else parts[:1]).encode()).hexdigest()[:12]
        header = self.scrub(header)
        if len(parts) == 5:
            return DecodedToken(kind="jwe", header=header, segments=5, fingerprint=fingerprint)
        payload: dict[str, Any] | None = None
        try:
            parsed = self._json(raw[1], "payload_not_json")
            payload = self.scrub(parsed) if isinstance(parsed, dict) else None
        except JwtDecodeError as exc:
            if exc.code in {"too_deep", "duplicate_keys", "bad_number"}:
                raise
        return DecodedToken(
            kind="jws",
            header=header,
            payload=payload,
            payload_is_json=payload is not None,
            signature_present=bool(raw[2]),
            signature_length=len(raw[2]),
            segments=3,
            fingerprint=fingerprint,
        )

    @classmethod
    def scrub(cls, value: Any) -> Any:
        """Blank out every compact token carried inside a string, a key or a nested value.

        Nesting is already capped at ``MAX_DEPTH``, so the recursion is shallow.
        """
        if isinstance(value, str):
            return NESTED_TOKEN.sub(NESTED_PLACEHOLDER, value)
        if isinstance(value, dict):
            return {cls.scrub(key): cls.scrub(item) for key, item in value.items()}
        if isinstance(value, list):
            return [cls.scrub(item) for item in value]
        return value

    @staticmethod
    def _b64url(segment: str) -> bytes:
        """Strict RFC 7515 Base64url: no padding, no standard-alphabet characters, no whitespace."""
        if not _B64URL.fullmatch(segment) or len(segment) % 4 == 1:
            raise JwtDecodeError("bad_base64url")
        try:
            return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        except (binascii.Error, ValueError) as exc:
            raise JwtDecodeError("bad_base64url") from exc

    def _json(self, data: bytes, code: str) -> Any:
        """Parse JSON while refusing duplicate keys, non-finite numbers, huge ints and deep nesting."""
        try:
            text = data.decode("utf-8")
            value = json.loads(
                text,
                object_pairs_hook=self._no_duplicates,
                parse_int=self._small_int,
                parse_float=self._finite_float,
                parse_constant=self._reject_constant,
            )
        except JwtDecodeError:
            raise
        except RecursionError as exc:
            raise JwtDecodeError("too_deep") from exc
        except (UnicodeDecodeError, ValueError) as exc:
            raise JwtDecodeError(code) from exc
        if self._depth(value) > self.MAX_DEPTH:
            raise JwtDecodeError("too_deep")
        return value

    @staticmethod
    def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise JwtDecodeError("duplicate_keys")
        return dict(pairs)

    def _small_int(self, literal: str) -> int:
        if len(literal.lstrip("-")) > self.MAX_INT_DIGITS:
            raise JwtDecodeError("bad_number")
        return int(literal)

    @staticmethod
    def _finite_float(literal: str) -> Any:
        """Floats like 1e400 overflow to infinity; keep the literal text so a rule can flag the odd type."""
        value = float(literal)
        return value if math.isfinite(value) else literal

    @staticmethod
    def _reject_constant(name: str) -> Any:
        raise JwtDecodeError("bad_number", f"{name} is not valid JSON")

    @staticmethod
    def _depth(value: Any) -> int:
        """Nesting depth, computed without recursion."""
        deepest = 0
        stack: list[tuple[Any, int]] = [(value, 1)]
        while stack:
            item, level = stack.pop()
            if isinstance(item, dict):
                children: Iterable[Any] = item.values()
            elif isinstance(item, list):
                children = item
            else:
                continue
            deepest = max(deepest, level)
            stack.extend((child, level + 1) for child in children)
        return deepest

