import pytest

from gva.errors import ScopeViolation
from gva.scope import Scope, ScopeGuard, ScopeRules
from gva.tools.nmap.ports import PortPlan
from gva.tools.nmap.profiles import PROFILES


def plan(allow=(), deny=()) -> PortPlan:
    scope = Scope(
        allow=ScopeRules(cidrs=["10.0.0.0/24"], ports=list(allow)),
        deny=ScopeRules(ports=list(deny)),
    )
    return PortPlan(ScopeGuard(scope).check_port)


def value_of(args, flag):
    return args[args.index(flag) + 1]


@pytest.mark.parametrize(
    ("spec", "ports"),
    [("80", [80]), ("80,443", [80, 443]), ("20-22,22,80", [20, 21, 22, 80]), ("1-3", [1, 2, 3])],
)
def test_expand(spec, ports):
    assert PortPlan.expand(spec) == ports


@pytest.mark.parametrize(
    ("ports", "text"),
    [([], ""), ([80], "80"), ([1, 2, 3, 5], "1-3,5"), ([443, 80, 81, 80], "80-81,443"), ([65535], "65535")],
)
def test_compress(ports, text):
    assert PortPlan.compress(ports) == text


def test_no_port_rules_leaves_profiles_untouched():
    for profile in PROFILES.values():
        assert plan().scan_args(profile) == list(profile.args)


def test_top_ports_profile_gets_exclusions_for_refused_ports():
    args = plan(allow=[22, 80]).scan_args(PROFILES[1])
    assert "--top-ports" in args and value_of(args, "--exclude-ports") == "1-21,23-79,81-65535"


def test_all_ports_profile_keeps_selection_and_excludes():
    args = plan(deny=["1-1024"]).scan_args(PROFILES[3])
    assert "-p-" in args and value_of(args, "--exclude-ports") == "1-1024"


def test_default_selection_profile_excludes_denied_port():
    args = plan(deny=[23]).scan_args(PROFILES[5])
    assert value_of(args, "--exclude-ports") == "23"


def test_explicit_profile_list_filtered_with_note():
    port_plan = plan(allow=["80-443"])
    args = port_plan.scan_args(PROFILES[4])
    assert value_of(args, "-p") == "80,443" and "--exclude-ports" not in args
    assert port_plan.notes and "3000" in port_plan.notes[0]


def test_explicit_profile_list_with_nothing_allowed_refused():
    with pytest.raises(ScopeViolation, match="profile 4"):
        plan(allow=[9999]).scan_args(PROFILES[4])


def test_scope_refusing_every_port_refused():
    with pytest.raises(ScopeViolation, match="every port"):
        plan(deny=["1-65535"]).scan_args(PROFILES[1])


def test_override_must_be_fully_in_scope():
    with pytest.raises(ScopeViolation):
        plan(allow=[80]).scan_args(PROFILES[1], "80,8080")
    args = plan(allow=[80, 443]).scan_args(PROFILES[3], "443")
    assert "-p-" not in args and "--top-ports" not in args and value_of(args, "-p") == "443"


def test_override_replaces_explicit_profile_list():
    args = plan().scan_args(PROFILES[4], "22")
    assert args.count("-p") == 1 and value_of(args, "-p") == "22"
