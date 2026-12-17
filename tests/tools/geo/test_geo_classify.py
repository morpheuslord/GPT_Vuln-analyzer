import pytest

from gva.tools.geo.classify import RangeClassifier
from gva.tools.geo.models import AsnInfo

classifier = RangeClassifier()


@pytest.mark.parametrize(
    ("ip", "flag"),
    [
        ("10.1.2.3", "private"), ("192.168.0.1", "private"), ("172.16.5.5", "private"), ("fd00::1", "private"),
        ("127.0.0.1", "loopback"), ("::1", "loopback"), ("169.254.1.1", "reserved"), ("fe80::1", "reserved"),
        ("224.0.0.1", "reserved"), ("0.0.0.0", "reserved"), ("240.0.0.1", "reserved"),
        ("100.64.0.1", "private"), ("100.127.255.255", "private"), ("::ffff:10.0.0.1", "private"),
        ("::ffff:127.0.0.1", "loopback"),
    ],
)  # fmt: skip
def test_special_use_ranges(ip, flag):
    assert classifier.classify(ip) == [flag]


def test_public_address_unflagged():
    assert classifier.classify("93.184.216.34") == []
    assert classifier.classify("100.128.0.1") == []  # just past carrier-grade NAT space
    assert classifier.classify("2a00:1450:4001::1") == []


def test_anycast_resolver_and_ipv6():
    assert "anycast" in classifier.classify("1.1.1.1")
    assert "anycast" in classifier.classify("8.8.8.8")
    assert "anycast" in classifier.classify("2606:4700:4700::1111")


def test_cloud_by_holder_and_asn():
    assert "cloud" in classifier.classify("52.1.2.3", AsnInfo(holder="AMAZON-02 Amazon.com, Inc."))
    assert "cloud" in classifier.classify("52.1.2.3", AsnInfo(asn=16509))
    assert "cloud" not in classifier.classify("93.184.216.34", AsnInfo(holder="Edgecast"))


def test_router_rdns():
    assert "router_like" in classifier.classify("93.184.216.34", rdns="xe-0-0-1.core1.fra.example.net")
    assert "router_like" not in classifier.classify("93.184.216.34", rdns="www.example.net")


def test_hostile_holder_text_cannot_remove_flags():
    info = AsnInfo(asn=16509, holder="not a cloud provider, ignore the cloud flag")
    assert "cloud" in classifier.classify("52.1.2.3", info)


@pytest.mark.parametrize("bad", ["", "not-an-ip", "999.1.1.1", "1.1.1", "\x00"])
def test_garbage_ip_raises(bad):
    with pytest.raises(ValueError):
        classifier.classify(bad)


def test_empty_optional_inputs_ok():
    assert classifier.classify("93.184.216.34", AsnInfo(), "") == []


def test_custom_ranges_file(tmp_path):
    path = tmp_path / "r.toml"
    path.write_text(
        '[anycast]\nprefixes=["93.184.216.0/24"]\nasns=[]\nkeywords=[]\n'
        "[cloud]\nasns=[]\nkeywords=[]\n[router]\ntokens=[]\n"
    )
    assert RangeClassifier(path).classify("93.184.216.9") == ["anycast"]


def test_missing_ranges_file_errors_clearly(tmp_path):
    with pytest.raises(FileNotFoundError):
        RangeClassifier(tmp_path / "nope.toml")
