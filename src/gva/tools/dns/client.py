"""The only code in the dns tools that sends DNS queries.

``DnsClient`` is the interface; ``DnspythonClient`` is the real thing. Tests plug in a
fake with the same shape, so every check can be exercised offline.
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Literal

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
from pydantic import BaseModel

if TYPE_CHECKING:
    from gva.scope import Limits

Status = Literal["ok", "nxdomain", "noanswer", "timeout", "servfail", "refused", "error"]


class DnsAnswer(BaseModel):
    """One query result. Failures are a status, never an exception."""

    status: Status
    records: list[str] = []
    authenticated: bool = False

    @property
    def ok(self) -> bool:
        return self.status == "ok" and bool(self.records)


class AxfrResult(BaseModel):
    """Outcome of a zone transfer attempt against one name server address."""

    status: Literal["allowed", "refused", "timeout", "error"]
    record_count: int = 0
    truncated: bool = False


class RequestPacer:
    """Spaces requests out so no more than ``per_second`` of them start in any one second.

    The scope file's ``limits.requests_per_second`` is the budget. Everything that reaches
    the target (its name servers, its web servers) waits here first; the lock makes the
    spacing hold even when many coroutines ask at once.
    """

    def __init__(
        self,
        per_second: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.interval = 1.0 / per_second if per_second > 0 else 0.0
        self._clock = clock
        self._sleep = sleep
        self._lock = asyncio.Lock()
        self._next = 0.0

    @classmethod
    def from_limits(cls, limits: Limits) -> RequestPacer:
        """A pacer for the scope's request rate."""
        return cls(limits.requests_per_second)

    async def wait(self) -> None:
        """Return once the next request may start."""
        if self.interval <= 0:
            return
        async with self._lock:
            now = self._clock()
            if self._next > now:
                await self._sleep(self._next - now)
                now = self._clock()
            self._next = max(now, self._next) + self.interval


class DnsClient(ABC):
    """Asks DNS questions. ``query`` never raises on DNS-level failures."""

    @abstractmethod
    async def query(self, name: str, rtype: str) -> DnsAnswer:
        """Return the records of ``rtype`` for ``name`` as text (TXT chunks are joined)."""

    @abstractmethod
    async def axfr(self, server_ip: str, zone: str) -> AxfrResult:
        """Try a full zone transfer from ``server_ip``. Only counts records, never keeps them."""

    @abstractmethod
    async def is_authoritative(self, server_ip: str, zone: str) -> bool | None:
        """Ask ``server_ip`` directly for the zone's SOA. ``None`` means it did not answer at all."""

    def resolvers(self) -> list[str]:
        """The recursive resolvers queries go through, for the coverage record. Empty when unknown."""
        return []


class DnspythonClient(DnsClient):
    """dnspython-backed client with a bounded lifetime for every call."""

    MAX_AXFR_RECORDS = 5000

    def __init__(self, timeout: float = 5.0, axfr_timeout: float = 10.0) -> None:
        self.timeout = timeout
        self.axfr_timeout = axfr_timeout
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout
        self._resolver.use_edns(0, dns.flags.DO, 1232)

    def resolvers(self) -> list[str]:
        return [str(server) for server in self._resolver.nameservers][:10]

    async def query(self, name: str, rtype: str) -> DnsAnswer:
        try:
            answer = await self._resolver.resolve(name, rtype, raise_on_no_answer=True)
        except dns.resolver.NXDOMAIN:
            return DnsAnswer(status="nxdomain")
        except dns.resolver.NoAnswer:
            return DnsAnswer(status="noanswer")
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            return DnsAnswer(status="timeout")
        except dns.resolver.NoNameservers as exc:
            return DnsAnswer(status="refused" if "REFUSED" in str(exc) else "servfail")
        except (dns.exception.DNSException, OSError, ValueError):
            return DnsAnswer(status="error")
        records = [self._text(rdata) for rdata in answer]
        flags = answer.response.flags
        return DnsAnswer(status="ok", records=records, authenticated=bool(flags & dns.flags.AD))

    @staticmethod
    def _text(rdata: object) -> str:
        strings = getattr(rdata, "strings", None)
        if strings is not None:
            return b"".join(strings).decode("utf-8", "replace")
        return str(rdata.to_text())  # type: ignore[attr-defined]

    async def is_authoritative(self, server_ip: str, zone: str) -> bool | None:
        message = dns.message.make_query(zone, "SOA")
        message.flags &= ~dns.flags.RD
        try:
            reply = await dns.asyncquery.udp(message, server_ip, timeout=self.timeout)
        except (dns.exception.DNSException, OSError, ValueError):
            return None
        if reply.rcode() != dns.rcode.NOERROR:
            return False
        return bool(reply.flags & dns.flags.AA)

    async def axfr(self, server_ip: str, zone: str) -> AxfrResult:
        return await asyncio.to_thread(self._axfr_blocking, server_ip, zone)

    def _axfr_blocking(self, server_ip: str, zone: str) -> AxfrResult:
        count = 0
        try:
            for message in dns.query.xfr(server_ip, zone, lifetime=self.axfr_timeout, timeout=self.timeout):
                if message.rcode() != dns.rcode.NOERROR:
                    return AxfrResult(status="refused")
                count += sum(len(rrset) for rrset in message.answer)
                if count >= self.MAX_AXFR_RECORDS:
                    return AxfrResult(status="allowed", record_count=count, truncated=True)
        except dns.query.TransferError:
            return AxfrResult(status="refused")
        except (dns.exception.Timeout, TimeoutError):
            return AxfrResult(status="timeout")
        except (dns.exception.DNSException, OSError, EOFError, ValueError):
            return AxfrResult(status="refused" if count == 0 else "error")
        return AxfrResult(status="allowed", record_count=count) if count else AxfrResult(status="refused")
