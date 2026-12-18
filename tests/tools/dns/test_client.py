import dns.exception
import dns.message
import dns.resolver
import pytest

from gva.tools.dns.client import DnspythonClient
from tests.tools.dns.fakes import FakeDnsClient

QUERY = dns.message.make_query("example.com", "TXT")


@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (dns.resolver.NXDOMAIN(), "nxdomain"),
        (dns.resolver.NoAnswer(), "noanswer"),
        (dns.resolver.LifetimeTimeout(timeout=1, errors=[]), "timeout"),
        # dnspython formats the message from the request's question, so the exception needs a real query.
        (dns.resolver.NoNameservers(request=QUERY, errors=[("1.1.1.1", True, 53, "SERVFAIL")]), "servfail"),
        (dns.resolver.NoNameservers(request=QUERY, errors=[("1.1.1.1", True, 53, "REFUSED")]), "refused"),
        (dns.exception.FormError(), "error"),
        (OSError("network unreachable"), "error"),
    ],
)
async def test_failures_become_statuses(monkeypatch, exc, status):
    client = DnspythonClient()

    async def boom(*a, **k):
        raise exc

    monkeypatch.setattr(client._resolver, "resolve", boom)
    answer = await client.query("example.com", "TXT")
    assert answer.status == status and not answer.ok


async def test_txt_chunks_are_joined(monkeypatch):
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype

    rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, '"v=spf1 " "-all"')
    client = DnspythonClient()

    class Resp:
        flags = 0

    class Ans(list):
        response = Resp()

    async def fake(*a, **k):
        return Ans([rdata])

    monkeypatch.setattr(client._resolver, "resolve", fake)
    assert (await client.query("example.com", "TXT")).records == ["v=spf1 -all"]


async def test_fake_client_semantics():
    fake = FakeDnsClient({"a.com": {"A": ["1.2.3.4"]}}, failures={("a.com", "TXT"): "timeout"})
    assert (await fake.query("a.com", "A")).ok
    assert (await fake.query("a.com", "MX")).status == "noanswer"
    assert (await fake.query("b.com", "A")).status == "nxdomain"
    assert (await fake.query("a.com", "TXT")).status == "timeout"
