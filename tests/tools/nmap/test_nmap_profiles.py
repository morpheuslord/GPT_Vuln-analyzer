import pytest
from pydantic import ValidationError

from gva.errors import ConfigError
from gva.scope import SafetyTier
from gva.tools.nmap.models import NmapInputs
from gva.tools.nmap.profiles import PROFILES, NmapProfile


def test_ten_profiles_ported():
    assert sorted(PROFILES) == list(range(1, 11))
    assert PROFILES[1].args == ("-Pn", "-sT", "-sV", "-T4", "--top-ports", "100")
    assert PROFILES[10].args == ("-Pn", "-sS", "-sV", "-O", "-p-", "-T4", "--script=default,vuln")


def test_tiers():
    assert all(PROFILES[n].tier is SafetyTier.SAFE_ACTIVE for n in (1, 2, 3, 4))
    assert all(PROFILES[n].tier is SafetyTier.INTRUSIVE for n in range(5, 11))


def test_needs_root():
    assert [n for n in PROFILES if PROFILES[n].needs_root] == [6, 7, 8, 9, 10]


@pytest.mark.parametrize("number", [0, 11, -1, 10**9])
def test_unknown_profile_error(number):
    with pytest.raises(ConfigError):
        NmapProfile.get(number)
    with pytest.raises(ValidationError):
        NmapInputs(target="10.0.0.1", profile=number)


@pytest.mark.parametrize(
    "target", ["-oN /tmp/x", "--script=evil", "a b", "", "\x00", "a" * 300, "-iL /etc/passwd", "a;b"]
)
def test_target_rejects_flag_injection(target):
    with pytest.raises(ValidationError):
        NmapInputs(target=target)


@pytest.mark.parametrize("target", ["10.0.0.0/24", "example.com", "::1", "fe80::1%eth0", "[::1]"])
def test_target_accepts_hosts(target):
    assert NmapInputs(target=target).target == target


@pytest.mark.parametrize("ports", ["0", "70000", "100-10", "-1", "80,,443", "abc", "1-2-3", ""])
def test_ports_rejected(ports):
    with pytest.raises(ValidationError):
        NmapInputs(target="a.com", ports=ports)


def test_ports_accepted_and_expanded():
    assert NmapInputs(target="a.com", ports="80,443,8000-8002").port_numbers() == [80, 443, 8000, 8001, 8002]


def test_extra_fields_forbidden_and_timeout_bounds():
    with pytest.raises(ValidationError):
        NmapInputs(target="a.com", sudo=True)
    with pytest.raises(ValidationError):
        NmapInputs(target="a.com", timeout_s=0)
