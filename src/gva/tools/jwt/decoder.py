"""Strict JWT decoding, done in code only (never by a model), plus the offline weak-secret test.

Ported from the v2 ``components/jwt.py``. Differences: Base64url is strict, expired tokens
still decode (v2 swallowed them), ``alg`` comes from the header instead of being forced to
HS256, and hostile JSON (duplicate keys, deep nesting, huge numbers) is refused.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, BinaryIO

from gva.errors import ConfigError, GVAError
from gva.tools.jwt.models import MAX_TOKEN_CHARS, DecodedToken, WeakSecretResult

_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

# A few very common secrets, tried even when the user supplies no wordlist.
COMMON_SECRETS = (
    "secret",
    "password",
    "123456",
    "changeme",
    "admin",
    "key",
    "jwt",
    "jwt_secret",
    "jwtsecret",
    "your-256-bit-secret",
    "your-secret",
    "mysecret",
    "my_secret",
    "supersecret",
    "secretkey",
    "secret_key",
    "test",
    "testing",
    "default",
    "letmein",
    "qwerty",
    "12345678",
    "123456789",
    "1234567890",
    "token",
    "private",
    "s3cr3t",
    "hs256-secret",
    "development",
    "dev",
    "prod",
    "production",
    "example",
    "sample",
    "demo",
    "foobar",
    "foo",
    "bar",
    "abc123",
    "pass",
    "passw0rd",
    "p@ssw0rd",
    "root",
    "toor",
    "gva",
    "app",
    "app_secret",
    "api",
    "api_key",
    "apikey",
    "auth",
    "authkey",
    "signing_key",
    "signingkey",
    "shhhhh",
    "shhh",
    "keyboard cat",
    "somesecret",
    "some-secret",
    "notsosecret",
    "thisisasecret",
    "this is a secret",
    "secret123",
    "secret1",
    "Secret",
    "SECRET",
    "JWT_SECRET",
    "jwt-secret",
    "jwt_secret_key",
    "node",
    "express",
    "flask",
    "django",
    "spring",
    "laravel",
    "rails",
    "default_secret",
    "",
)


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
        if len(parts) == 5:
            return DecodedToken(kind="jwe", header=header, segments=5, fingerprint=fingerprint)
        payload: dict[str, Any] | None = None
        try:
            parsed = self._json(raw[1], "payload_not_json")
            payload = parsed if isinstance(parsed, dict) else None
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


class WeakSecretTester:
    """Offline dictionary test of an HMAC-signed token, for the user's own tokens only."""

    MAX_LINE = 256

    def __init__(self, candidates: Iterable[str] = (), limit: int = 100_000) -> None:
        self._candidates = candidates
        self._limit = limit

    @classmethod
    def from_file(cls, path: Path | None, limit: int = 100_000) -> WeakSecretTester:
        """Read candidates lazily from the user's file. A single huge line is cut, never loaded whole."""
        if path is None:
            return cls((), limit)
        try:
            handle = path.open("rb")
        except OSError as exc:
            raise ConfigError(f"cannot read wordlist {path}: {exc.strerror}") from exc
        return cls(cls._lines(handle), limit)

    @classmethod
    def _lines(cls, handle: BinaryIO) -> Iterator[str]:
        with handle:
            while chunk := handle.readline(cls.MAX_LINE + 1):
                if len(chunk) > cls.MAX_LINE and not chunk.endswith(b"\n"):
                    while (rest := handle.readline(65_536)) and not rest.endswith(b"\n"):
                        pass
                    continue
                yield chunk.rstrip(b"\r\n").decode("utf-8", "replace")

    def test(self, token: str, decoded: DecodedToken) -> WeakSecretResult:
        """Try each candidate against the signature. Only HS256/384/512 JWS tokens qualify."""
        alg = decoded.header.get("alg")
        digest = _HMAC_ALGS.get(alg) if isinstance(alg, str) else None
        if decoded.kind != "jws" or digest is None or not decoded.signature_present:
            return WeakSecretResult(reason="not an HMAC-signed token")
        signing_input, _, signature = token.rpartition(".")
        expected = self._b64url_bytes(signature)
        tried = 0
        seen: set[str] = set()
        for rank, secret in enumerate(self._iter(), start=1):
            if tried >= self._limit:
                break
            if secret in seen:
                continue
            seen.add(secret)
            tried += 1
            mac = hmac.new(secret.encode("utf-8", "surrogatepass"), signing_input.encode(), digest).digest()
            if hmac.compare_digest(mac, expected):
                return WeakSecretResult(tested=True, found=True, rank=rank, secret_length=len(secret), tried=tried)
        return WeakSecretResult(tested=True, tried=tried)

    def _iter(self) -> Iterable[str]:
        yield from COMMON_SECRETS
        for secret in self._candidates:
            yield secret[: self.MAX_LINE]

    @staticmethod
    def _b64url_bytes(segment: str) -> bytes:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
