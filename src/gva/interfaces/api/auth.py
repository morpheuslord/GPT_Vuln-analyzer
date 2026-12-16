"""Bearer-token auth and the rule for which addresses the server may bind to."""

from __future__ import annotations

import hmac
import ipaddress

from fastapi import Request
from pydantic import SecretStr

from gva.errors import ConfigError

MAX_AUTH_HEADER = 4096


class ApiError(Exception):
    """An error with a status and a stable code, rendered as ``ErrorBody`` by the app."""

    def __init__(self, status: int, code: str, detail: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.headers = headers or {}


class BindPolicy:
    """Only loopback addresses may run without a token."""

    @staticmethod
    def is_loopback(host: str) -> bool:
        if host.strip().lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host.strip().strip("[]")).is_loopback
        except ValueError:
            return False

    @classmethod
    def check(cls, host: str, token: SecretStr | None) -> None:
        """Refuse a non-loopback bind unless a token is set."""
        has_token = token is not None and bool(token.get_secret_value())
        if not cls.is_loopback(host) and not has_token:
            raise ConfigError(
                f"refusing to bind to {host!r} without authentication: set GVA_API_TOKEN, "
                "or bind to 127.0.0.1"
            )


class TokenAuth:
    """FastAPI dependency that enforces ``Authorization: Bearer <token>`` when a token is set."""

    def __init__(self, token: SecretStr | None) -> None:
        secret = token.get_secret_value() if token is not None else ""
        self._expected = secret.encode("utf-8") if secret else None

    @property
    def required(self) -> bool:
        return self._expected is not None

    def is_authorised(self, request: Request) -> bool:
        """True when no token is configured or the request carries the right one."""
        if self._expected is None:
            return True
        header = request.headers.get("authorization", "")
        if len(header) > MAX_AUTH_HEADER:
            return False
        scheme, _, presented = header.partition(" ")
        if scheme.lower() != "bearer":
            return False
        return hmac.compare_digest(presented.strip().encode("utf-8"), self._expected)

    async def __call__(self, request: Request) -> None:
        if not self.is_authorised(request):
            raise ApiError(401, "unauthorized", "missing or invalid bearer token", {"WWW-Authenticate": "Bearer"})

