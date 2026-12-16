"""The only code in the HTTP tool that talks to a server. GET, HEAD and OPTIONS, scope-checked on every hop."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

import httpx

from gva import __version__
from gva.errors import GVAError, ScopeViolation
from gva.tools.http.models import HttpResponseRecord

if TYPE_CHECKING:
    from gva.core.run import RunContext

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
TEXTUAL = ("text/", "json", "xml", "javascript")
MAX_HEADERS = 200
MAX_HEADER_VALUE = 8_192


class FetchError(GVAError):
    """The request failed (network error, timeout, TLS failure)."""


class SafeFetcher:
    """Sends only safe-method requests, never carries credentials, and re-checks scope after every redirect."""

    def __init__(
        self,
        ctx: RunContext,
        *,
        timeout: float = 15.0,
        max_body: int = 262_144,
        max_redirects: int = 5,
        rps: float = 5.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ctx = ctx
        self.timeout = timeout
        self.max_body = max_body
        self.max_redirects = max_redirects
        self._interval = 1.0 / rps if rps > 0 else 0.0
        self._sleep, self._clock = sleep, clock
        self._last = float("-inf")

    async def fetch(self, method: str, url: str, headers: dict[str, str] | None = None) -> HttpResponseRecord:
        """Fetch ``url``. Any method outside GET/HEAD/OPTIONS is refused before a request is built."""
        if method not in SAFE_METHODS:
            raise ScopeViolation(f"method {method!r} is not allowed; only GET, HEAD and OPTIONS are sent")
        chain: list[str] = []
        blocked: str | None = None
        sent = {"User-Agent": f"gva/{__version__}", "Accept": "*/*", **(headers or {})}
        async with httpx.AsyncClient(follow_redirects=False, verify=True, timeout=self.timeout, cookies=None) as client:
            for hop in range(self.max_redirects + 1):
                await self._admit(url, first=hop == 0)
                record = await self._send(client, method, url, sent)
                location = record.first("location")
                if record.status in (301, 302, 303, 307, 308) and location and hop < self.max_redirects:
                    nxt = urljoin(url, location)
                    chain.append(url)
                    try:
                        await self._admit(nxt, first=False)
                    except ScopeViolation as exc:
                        blocked = f"{nxt[:200]}: {exc}"
                        break
                    url = nxt
                    continue
                break
        record.redirect_chain = chain
        record.blocked_redirect = blocked
        return record

    async def _admit(self, url: str, first: bool) -> None:
        """Scope, scheme, port and DNS checks, then the rate limit."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ScopeViolation(f"only http and https URLs are allowed, got {url[:80]!r}")
        self.ctx.guard.check_target(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        self.ctx.guard.check_port(port)
        try:
            ipaddress.ip_address(parts.hostname)
        except ValueError:
            await self.ctx.resolve(parts.hostname)
        wait = self._last + self._interval - self._clock()
        if wait > 0:
            await self._sleep(wait)
        self._last = self._clock()

    async def _send(self, client: httpx.AsyncClient, method: str, url: str, headers: dict[str, str]) -> HttpResponseRecord:
        try:
            async with asyncio.timeout(self.timeout * 2):
                async with client.stream(method, url, headers=headers) as response:
                    body, truncated = b"", False
                    if method == "GET":
                        async for chunk in response.aiter_bytes():
                            body += chunk
                            if len(body) >= self.max_body:
                                body, truncated = body[: self.max_body], True
                                break
                    return self._record(response, body, truncated)
        except (httpx.HTTPError, TimeoutError) as exc:
            raise FetchError(f"{type(exc).__name__} while fetching {url[:120]}") from exc

    @staticmethod
    def _record(response: httpx.Response, body: bytes, truncated: bool) -> HttpResponseRecord:
        raw_headers = [(k.lower(), v[:MAX_HEADER_VALUE]) for k, v in response.headers.multi_items()]
        ctype = response.headers.get("content-type", "")
        text = body.decode(response.encoding or "utf-8", "replace") if any(t in ctype.lower() for t in TEXTUAL) else ""
        return HttpResponseRecord(
            url=str(response.url), status=response.status_code, http_version=response.http_version,
            headers=raw_headers[:MAX_HEADERS], set_cookies=[v[:MAX_HEADER_VALUE] for v in response.headers.get_list("set-cookie")][:50],
            body_excerpt=text, body_truncated=truncated, content_type=ctype[:200],
        )  # fmt: skip
