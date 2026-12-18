"""The only code in the HTTP tool that talks to a server. GET, HEAD and OPTIONS, scope-checked on every hop.

Every hop is resolved through ``ctx.resolve`` (which applies the scope to the addresses) and the
connection then goes to exactly that vetted address. httpx never does its own DNS lookup, so a
name cannot answer the scope check with one address and the connection with another (DNS rebinding).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx
import idna

from gva import __version__
from gva.errors import GVAError, ScopeViolation
from gva.tools.http.models import HttpResponseRecord

if TYPE_CHECKING:
    from gva.core.run import RunContext

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Request headers a caller may never add: the fetcher sends no credentials and no cookies.
CREDENTIAL_HEADERS = frozenset({"cookie", "authorization", "proxy-authorization"})
TEXTUAL = ("text/", "json", "xml", "javascript")
MAX_HEADERS = 200
MAX_HEADER_VALUE = 8_192
# Where the Location header is parked so httpx never tries to parse it (see SafeFetcher._park_location).
PARKED_LOCATION = "x-gva-parked-location"


class FetchError(GVAError):
    """The request failed (network error, timeout, TLS failure)."""


class PinnedBackend(httpcore.AsyncNetworkBackend):
    """Opens TCP connections only to addresses the scope check already approved.

    TLS still verifies the certificate against the host name, because httpcore takes the
    server name from the URL, not from the address we connect to.
    """

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()
        self._pins: dict[str, str] = {}

    def pin(self, host: str, address: str) -> None:
        """Remember the vetted address for a host name (or an IP literal for itself).

        httpx connects using the IDNA (punycode) spelling of a name, so that spelling is pinned too.
        """
        name = host.strip("[]").lower()
        self._pins[name] = address
        with contextlib.suppress(idna.IDNAError, UnicodeError, ValueError):
            self._pins[idna.encode(name, uts46=True).decode("ascii")] = address

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        address = self._pins.get(host.strip("[]").lower())
        if address is None:
            raise httpcore.ConnectError(f"{host[:80]} was not checked against the scope; refusing to connect")
        return await self._inner.connect_tcp(
            address, port, timeout=timeout, local_address=local_address, socket_options=socket_options
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets are never used")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx's normal transport, except every connection goes through ``PinnedBackend``.

    No proxy is used and no environment proxy settings are read: a proxy would do its own DNS
    and bring the rebinding gap back.
    """

    def __init__(self, backend: PinnedBackend) -> None:
        super().__init__(verify=True, trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=True, trust_env=False),
            max_connections=10,
            max_keepalive_connections=0,
            network_backend=backend,
        )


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
        backend: PinnedBackend | None = None,
    ) -> None:
        self.ctx = ctx
        self.timeout = timeout
        self.max_body = max_body
        self.max_redirects = max_redirects
        self._interval = 1.0 / rps if rps > 0 else 0.0
        self._sleep, self._clock = sleep, clock
        self._last = float("-inf")
        self._backend = backend or PinnedBackend()

    async def fetch(self, method: str, url: str, headers: dict[str, str] | None = None) -> HttpResponseRecord:
        """Fetch ``url``. Any method outside GET/HEAD/OPTIONS is refused before a request is built."""
        if method not in SAFE_METHODS:
            raise ScopeViolation(f"method {method!r} is not allowed; only GET, HEAD and OPTIONS are sent")
        chain: list[str] = []
        blocked: str | None = None
        extra = {k: v for k, v in (headers or {}).items() if k.strip().lower() not in CREDENTIAL_HEADERS}
        sent = {"User-Agent": f"gva/{__version__}", "Accept": "*/*", **extra}
        transport = PinnedTransport(self._backend)
        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=False,
            timeout=self.timeout,
            trust_env=False,
            event_hooks={"response": [self._park_location]},
        ) as client:
            await self._admit(url)
            for hop in range(self.max_redirects + 1):
                record = await self._send(client, method, url, sent)
                location = record.first("location")
                if record.status in (301, 302, 303, 307, 308) and location and hop < self.max_redirects:
                    nxt = urljoin(url, location)
                    chain.append(url)
                    try:
                        await self._admit(nxt)  # every hop is scope-checked, resolved and pinned again
                    except ScopeViolation as exc:
                        blocked = f"{nxt[:200]}: {exc}"
                        break
                    url = nxt
                    continue
                break
        record.redirect_chain = chain
        record.blocked_redirect = blocked
        return record

    async def _admit(self, url: str) -> None:
        """Scope, scheme, port and DNS checks, then pin the vetted address and apply the rate limit."""
        parts = urlsplit(url)
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise ScopeViolation(f"URL has an invalid port: {url[:80]!r}") from None
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ScopeViolation(f"only http and https URLs are allowed, got {url[:80]!r}")
        self.ctx.guard.check_target(url)
        self.ctx.guard.check_port(port)
        host = parts.hostname
        try:
            address = str(ipaddress.ip_address(host))
        except ValueError:
            addresses = await self.ctx.resolve(host)
            if not addresses:
                raise ScopeViolation(f"{host[:80]} did not resolve to any address") from None
            address = addresses[0]
        self._backend.pin(host, address)
        wait = self._last + self._interval - self._clock()
        if wait > 0:
            await self._sleep(wait)
        self._last = self._clock()

    async def _send(
        self, client: httpx.AsyncClient, method: str, url: str, headers: dict[str, str]
    ) -> HttpResponseRecord:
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
    async def _park_location(response: httpx.Response) -> None:
        """Move the Location header out of httpx's way.

        httpx parses Location even with redirects off, and some values (``javascript:alert(1)``) make it
        raise before the reply reaches us. This fetcher follows redirects itself, after a scope check, so
        the header is parked under another name and ``_record`` puts it back.
        """
        location = response.headers.get("location")
        if location is not None:
            del response.headers["location"]
            response.headers[PARKED_LOCATION] = location

    @staticmethod
    def mask_cookie(line: str) -> str:
        """Replace a Set-Cookie value with placeholder characters of the same length.

        The audit only needs the name, the attributes, the value's length and whether it is shaped
        like a JWT, so the real value (a session the server just handed out) is never kept.
        """
        head, sep, attrs = line.partition(";")
        name, eq, value = head.partition("=")
        if not eq:
            return line
        keep = 3 if value.lstrip().startswith("eyJ") else 0
        start = len(value) - len(value.lstrip())
        masked = value[: start + keep] + "".join("." if c == "." else "x" for c in value[start + keep :])
        return f"{name}={masked}{sep}{attrs}"

    @classmethod
    def _record(cls, response: httpx.Response, body: bytes, truncated: bool) -> HttpResponseRecord:
        raw_headers = [
            ("location" if k.lower() == PARKED_LOCATION else k.lower(), v[:MAX_HEADER_VALUE])
            for k, v in response.headers.multi_items()
            if k.lower() != "set-cookie"
        ]
        ctype = response.headers.get("content-type", "")
        text = body.decode(response.encoding or "utf-8", "replace") if any(t in ctype.lower() for t in TEXTUAL) else ""
        return HttpResponseRecord(
            url=str(response.url), status=response.status_code, http_version=response.http_version,
            headers=raw_headers[:MAX_HEADERS],
            set_cookies=[cls.mask_cookie(v[:MAX_HEADER_VALUE]) for v in response.headers.get_list("set-cookie")][:50],
            body_excerpt=text, body_truncated=truncated, content_type=ctype[:200],
        )  # fmt: skip
