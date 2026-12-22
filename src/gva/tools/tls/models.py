"""Input and observation models for the TLS tool."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_IPV6 = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")


class TlsInput(BaseModel):
    """What the user hands to ``gva scan tls``."""

    target: str = Field(min_length=1, max_length=300, json_schema_extra={"primary": True})
    port: int = Field(default=443, ge=1, le=65535)
    profile: Literal["modern", "intermediate", "old"] = "intermediate"
    engine: Literal["auto", "testssl", "builtin"] = "auto"
    testssl_path: Path | None = None
    timeout: float = Field(default=30, gt=0, le=600)
    testssl_timeout: int = Field(default=300, ge=10, le=3600)
    starttls: Literal["smtp", "imap", "pop3", "ftp"] | None = None
    # Built-in engine only: ask whether TLS 1.0 and 1.1 are accepted with one ClientHello each.
    legacy_protocols: bool = True
    host: str = Field(default="", exclude=True)

    @field_validator("target")
    @classmethod
    def _clean(cls, value: str) -> str:
        value = value.strip()
        if not value or value.startswith("-") or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("target must be a host, host:port or https URL without spaces or a leading dash")
        return value

    @model_validator(mode="after")
    def _split(self) -> TlsInput:
        text = re.sub(r"^https://", "", self.target, flags=re.I).split("/")[0]
        if "@" in text or "://" in text:
            raise ValueError("target must not contain credentials or a non-https scheme")
        port = self.port
        if text.startswith("["):
            if "]" not in text:
                raise ValueError("bad IPv6 target")
            host, _, rest = text[1:].partition("]")
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
            elif rest:
                raise ValueError("bad IPv6 target")
            if not _IPV6.fullmatch(host):
                raise ValueError("bad IPv6 address")
        else:
            host, sep, tail = text.rpartition(":") if text.count(":") == 1 else (text, "", "")
            if not sep:
                host = text
            elif tail.isdigit():
                port = int(tail)
            else:
                raise ValueError("bad port")
            # A fully qualified name may end in one dot (example.com.); the rest of the name must still be valid.
            host = host.removesuffix(".")
            if not _HOST.fullmatch(host):
                raise ValueError("bad host name")
        if not 1 <= port <= 65535:
            raise ValueError("port out of range")
        self.port = port
        self.host = host.lower()
        return self


class CipherEntry(BaseModel):
    """One suite a server accepted."""

    name: str
    bits: int | None = None
    forward_secrecy: bool | None = None


class CertInfo(BaseModel):
    """What was read from the leaf certificate and chain. Name fields are attacker-controlled text."""

    subject_cn: str | None = None
    sans: list[str] = []
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    key_type: str | None = None
    key_bits: int | None = None
    sig_alg: str | None = None
    chain_trusted: bool | None = None
    chain_issues: list[str] = []
    hostname_match: bool | None = None


class VulnResult(BaseModel):
    """A named vulnerability check. ``vulnerable`` is None when the check did not run."""

    vulnerable: bool | None = None
    detail: str = ""


class TlsObservation(BaseModel):
    """Engine-neutral result of a TLS scan. ``None`` always means "not checked", never "fine"."""

    engine: Literal["testssl", "builtin"]
    engine_version: str | None = None
    protocols: dict[str, bool | None] = {}
    ciphers: dict[str, list[CipherEntry]] = {}
    certificate: CertInfo | None = None
    ocsp_stapling: bool | None = None
    hsts_max_age: int | None = None
    hsts_include_subdomains: bool | None = None
    hsts_preload: bool | None = None
    server_cipher_order: bool | None = None
    vulnerabilities: dict[str, VulnResult] = {}
    skipped: list[str] = []
    raw_findings: list[dict[str, str]] = []
