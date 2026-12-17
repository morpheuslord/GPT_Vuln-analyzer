"""Builders for test tokens. Nothing here signs with a real key."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any


def b64(data: bytes | str | dict[str, Any] | list[Any]) -> str:
    if isinstance(data, (dict, list)):
        data = json.dumps(data, separators=(",", ":"))
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(  # noqa: S107
    header: dict[str, Any], payload: dict[str, Any] | str, secret: str | None = "secret", sig: str | None = None
) -> str:
    """A compact JWS. HS* headers are really signed with ``secret``; ``sig`` overrides the signature segment."""
    signing = f"{b64(header)}.{b64(payload)}"
    if sig is None:
        alg = str(header.get("alg", ""))
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
        sig = b64(hmac.new((secret or "").encode(), signing.encode(), digest).digest()) if digest else b64(b"\x01" * 32)
    return f"{signing}.{sig}"


def make_jwe(header: dict[str, Any]) -> str:
    return ".".join([b64(header), b64(b"key"), b64(b"iv" * 6), b64(b"cipher"), b64(b"tag" * 5)])
