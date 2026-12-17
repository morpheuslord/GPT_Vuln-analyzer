import pytest
from pydantic import ValidationError

from gva.tools.dns.models import DnsInput


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("EXAMPLE.com.", "example.com"),
        ("  Example.Com  ", "example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("a-b.example.co.uk", "a-b.example.co.uk"),
    ],
)
def test_domain_is_cleaned(raw, expected):
    assert DnsInput(domain=raw).domain == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "127.0.0.1",
        "::1",
        "https://example.com",
        "example.com/path",
        "user@example.com",
        "a..b.com",
        "-bad.example.com",
        "bad-.example.com",
        "exa mple.com",
        "a" * 64 + ".com",
        ".".join(["abcdefghij"] * 30) + ".com",
        "😀.example",
        "example.com:53",
        "under_score.example.com",
        None,
        42,
    ],
)
def test_bad_domains_rejected(raw):
    with pytest.raises(ValidationError):
        DnsInput(domain=raw)


def test_selectors_validated():
    assert DnsInput(domain="example.com", dkim_selectors=["s1", "my.sel-2"]).dkim_selectors
    for bad in ["../x", "UP per", "a" * 100, "", "sel ector", "x;y"]:
        with pytest.raises(ValidationError):
            DnsInput(domain="example.com", dkim_selectors=[bad])


def test_too_many_selectors_and_unknown_field():
    with pytest.raises(ValidationError):
        DnsInput(domain="example.com", dkim_selectors=[f"s{i}" for i in range(51)])
    with pytest.raises(ValidationError):
        DnsInput(domain="example.com", surprise=1)
