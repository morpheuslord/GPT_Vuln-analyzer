"""Input and data models for the JWT tool."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, SecretStr, field_validator

# Longest token we will look at. Real tokens are a few hundred bytes to a few KB.
MAX_TOKEN_CHARS = 16_384


class JwtInput(BaseModel):
    """What the user hands to ``gva scan jwt``.

    Only the token. There is deliberately no wordlist: GVA triages tokens and never tries
    to guess, crack or brute-force a signing secret.
    """

    token: SecretStr = Field(min_length=1, max_length=MAX_TOKEN_CHARS, json_schema_extra={"primary": True})

    @field_validator("token", mode="before")
    @classmethod
    def _strip_ends(cls, value: Any) -> Any:
        """A pasted token often has a trailing newline; only the ends are trimmed, never the middle."""
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        return value.strip() if isinstance(value, str) else value


class DecodedToken(BaseModel):
    """A token after decoding. Holds neither the raw token nor the signature bytes."""

    kind: Literal["jws", "jwe"]
    header: dict[str, Any]
    payload: dict[str, Any] | None = None
    payload_is_json: bool = False
    signature_present: bool = False
    signature_length: int = 0
    segments: int
    fingerprint: str = Field(description="First 12 hex of sha256 over the signed part; not reversible to the token.")

