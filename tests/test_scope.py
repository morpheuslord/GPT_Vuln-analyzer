"""Scope file model and ScopeGuard: good, bad, expected-error, odd and hostile inputs."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.errors import ConfigError, ScopeViolation
from gva.scope import (
    Limits,
    PortRange,
    SafetyPolicy,
    SafetyTier,
    Scope,
    ScopeGuard,
    ScopeRules,
    Target,
)


def guard_for(*, allow: ScopeRules | None = None, deny: ScopeRules | None = None, **kwargs: object) -> ScopeGuard:
    flag = bool(kwargs.pop("flag", False))
    scope = Scope(allow=allow or ScopeRules(), deny=deny or ScopeRules(), **kwargs)  # type: ignore[arg-type]
    return ScopeGuard(scope, allow_intrusive_flag=flag)


def domains(*names: str) -> ScopeRules:
    return ScopeRules(domains=list(names))


class TestSafetyTier:
    def test_rank_orders_tiers(self) -> None:
        assert [t.rank for t in (SafetyTier.PASSIVE, SafetyTier.SAFE_ACTIVE, SafetyTier.INTRUSIVE)] == [0, 1, 2]


class TestDenyAndAllow:
    def test_deny_beats_allow(self) -> None:
        guard = guard_for(allow=domains("*.example.com"), deny=domains("admin.example.com"))
        assert guard.check_target("www.example.com").kind == "domain"
        with pytest.raises(ScopeViolation, match="deny"):
            guard.check_target("admin.example.com")

    def test_deny_cidr_beats_allow_cidr(self) -> None:
        guard = guard_for(allow=ScopeRules(cidrs=["10.0.0.0/8"]), deny=ScopeRules(cidrs=["10.1.0.0/16"]))
        guard.check_target("10.2.3.4")
        with pytest.raises(ScopeViolation):
            guard.check_target("10.1.3.4")
        with pytest.raises(ScopeViolation):
            guard.check_target("10.0.0.0/8")  # overlaps a denied block

    def test_empty_scope_allows_nothing(self) -> None:
        guard = guard_for()
        for target in ("example.com", "1.2.3.4", "https://example.com/"):
            with pytest.raises(ScopeViolation):
                guard.check_target(target)

    def test_wildcard_domain_excludes_apex(self) -> None:
        guard = guard_for(allow=domains("*.example.com"))
        guard.check_target("a.example.com")
        guard.check_target("a.b.example.com")
        with pytest.raises(ScopeViolation):
            guard.check_target("example.com")
        with pytest.raises(ScopeViolation):
            guard.check_target("badexample.com")
        with pytest.raises(ScopeViolation):
            guard.check_target("example.com.evil.net")

    def test_apex_domain_excludes_subdomains(self) -> None:
        guard = guard_for(allow=domains("example.com"))
        guard.check_target("example.com")
        with pytest.raises(ScopeViolation):
            guard.check_target("www.example.com")

    def test_idna_and_case_normalised(self) -> None:
        guard = guard_for(allow=domains("*.bücher.example.com", "Apex.Example.ORG."))
        assert guard.check_target("WWW.XN--BCHER-KVA.example.com.").value == ("www.xn--bcher-kva.example.com")
        assert guard.check_target("www.bücher.example.com").value == "www.xn--bcher-kva.example.com"
        assert guard.check_target("APEX.example.org.").value == "apex.example.org"

    def test_idna_rule_matches_punycode_target(self) -> None:
        guard = guard_for(allow=domains("bücher.example.com"))
        assert guard.check_target("xn--bcher-kva.example.com").host == "xn--bcher-kva.example.com"

    def test_cidr_membership_ipv4_ipv6(self) -> None:
        guard = guard_for(allow=ScopeRules(cidrs=["192.0.2.0/24", "2001:db8::/32"]))
        assert guard.check_target("192.0.2.9").kind == "ip"
        assert guard.check_target("2001:db8::1").kind == "ip"
        assert guard.check_target("192.0.2.0/25").kind == "cidr"
        for bad in ("192.0.3.1", "2001:db9::1", "192.0.2.0/23"):
            with pytest.raises(ScopeViolation):
                guard.check_target(bad)

    def test_ipv4_mapped_ipv6_is_checked_as_ipv4(self) -> None:
        guard = guard_for(allow=ScopeRules(cidrs=["10.0.0.0/8"]), deny=ScopeRules(cidrs=["10.9.0.0/16"]))
        guard.check_target("::ffff:10.1.1.1")
        with pytest.raises(ScopeViolation):
            guard.check_target("::ffff:10.9.1.1")
        with pytest.raises(ScopeViolation):
            guard.check_target("::ffff:8.8.8.8")


class TestUrls:
    def test_url_prefix_match(self) -> None:
        guard = guard_for(allow=ScopeRules(urls=["https://api.example.com/v1"]))
        target = guard.check_target("https://api.example.com/v1/users?x=1")
        assert (target.kind, target.host, target.port) == ("url", "api.example.com", None)
        guard.check_target("https://API.example.com/v1")
        for bad in (
            "http://api.example.com/v1",  # scheme
            "https://api.example.com/v2",  # path
            "https://api.example.com/v1x",  # not a path segment boundary
            "https://api.example.com:8443/v1",  # port
            "https://other.example.com/v1",  # host
        ):
            with pytest.raises(ScopeViolation):
                guard.check_target(bad)

    def test_url_path_traversal_cannot_escape_prefix(self) -> None:
        guard = guard_for(allow=ScopeRules(urls=["https://example.com/app"]))
        for bad in ("https://example.com/app/../admin", "https://example.com/app/%2e%2e/admin"):
            with pytest.raises(ScopeViolation):
                guard.check_target(bad)

    def test_url_with_userinfo_trick_uses_real_host(self) -> None:
        guard = guard_for(allow=domains("good.example.com"))
        with pytest.raises(ScopeViolation):
            guard.check_target("https://good.example.com@evil.example.net/")
        with pytest.raises(ScopeViolation):
            guard.check_target("https://evil.example.net\\@good.example.com/")

    def test_url_host_allowed_by_domain_rule(self) -> None:
        guard = guard_for(allow=domains("example.com"))
        assert guard.check_target("https://example.com:8443/x").port == 8443

    def test_url_host_allowed_by_cidr_rule(self) -> None:
        guard = guard_for(allow=ScopeRules(cidrs=["192.0.2.0/24"]))
        assert guard.check_target("http://192.0.2.5:8080/").host == "192.0.2.5"
        assert guard.check_target("http://[::ffff:192.0.2.5]/").host == "192.0.2.5"

    def test_denied_url_prefix(self) -> None:
        guard = guard_for(allow=domains("example.com"), deny=ScopeRules(urls=["https://example.com/admin"]))
        guard.check_target("https://example.com/public")
        with pytest.raises(ScopeViolation):
            guard.check_target("https://example.com/admin/users")

    def test_deny_url_ignores_scheme_port_and_path_case(self) -> None:
        guard = guard_for(allow=domains("example.com"), deny=ScopeRules(urls=["https://example.com/admin"]))
        for bad in (
            "http://example.com/admin",
            "https://example.com:8443/admin/x",
            "http://example.com:8080/ADMIN",
            "https://example.com/Admin/../admin",
        ):
            with pytest.raises(ScopeViolation, match="deny"):
                guard.check_target(bad)
        guard.check_target("https://example.com/administrator")  # not the same path segment
        guard.check_target("https://example.com/public")

    @pytest.mark.parametrize(
        "bad", ["ftp://example.com/", "file:///etc/passwd", "javascript://example.com/%0aalert(1)"]
    )
    def test_non_http_schemes_refused(self, bad: str) -> None:
        with pytest.raises(ScopeViolation):
            guard_for(allow=domains("example.com")).check_target(bad)


class TestLoadChecks:
    @pytest.mark.parametrize("cidr", ["0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/31"])
    def test_scope_too_broad_rejected(self, cidr: str) -> None:
        with pytest.raises(ConfigError, match="scope too broad"):
            ScopeRules(cidrs=[cidr])

    @pytest.mark.parametrize("cidr", ["10.0.0.0/8", "2001:db8::/32", "192.0.2.1/32"])
    def test_boundary_prefixes_accepted(self, cidr: str) -> None:
        assert len(ScopeRules(cidrs=[cidr]).cidrs) == 1

    @pytest.mark.parametrize("port", [0, 70000, "100-10", -1, "0-5", "1-70000", "abc", "", "1-2-3", True, 1.5, "٣"])
    def test_bad_ports_rejected(self, port: object) -> None:
        with pytest.raises(ValueError):
            ScopeRules(ports=[port])  # type: ignore[list-item]

    def test_good_ports(self) -> None:
        rules = ScopeRules(ports=[443, "80", "8000-8100"])
        assert 8050 in rules.ports[2] and 443 in rules.ports[0] and 81 not in rules.ports[1]

    @pytest.mark.parametrize(
        "name",
        ["", "   ", "a..b", "a b.com", "a_b.com", "evil.com/path", "*.", "*", "*.com", "-bad.com", "a" * 64 + ".com"],
    )
    def test_bad_domain_rules_rejected(self, name: str) -> None:
        with pytest.raises(ValueError):
            ScopeRules(domains=[name])

    def test_domain_rules_normalised(self) -> None:
        assert ScopeRules(domains=["BÜCHER.Example.com.", "*.EXAMPLE.org"]).domains == [
            "xn--bcher-kva.example.com",
            "*.example.org",
        ]

    def test_unknown_keys_rejected(self) -> None:
        with pytest.raises(ValueError):
            Scope.model_validate({"allow": {"domain": ["example.com"]}})
        with pytest.raises(ValueError):
            Limits(requests_per_second=0)

    def test_from_file_good(self, tmp_path: Path) -> None:
        path = tmp_path / "scope.yaml"
        path.write_text(
            "allow:\n  domains: ['*.example.com']\n  cidrs: ['192.0.2.0/24']\n  ports: [80, '8000-8100']\n"
            "deny:\n  domains: [admin.example.com]\n"
            "safety:\n  non_production: true\nlimits:\n  max_hosts: 10\n"
        )
        scope = Scope.from_file(path)
        assert scope.limits.max_hosts == 10
        assert scope.safety == SafetyPolicy(non_production=True)
        ScopeGuard(scope).check_target("x.example.com")

    @pytest.mark.parametrize(
        "content",
        [
            "allow: [unclosed",
            "- just\n- a list\n",
            "",
            "just a string",
            "allow:\n  domains: example.com\n",
            "allow:\n  cidrs: ['0.0.0.0/0']\n",
            "unknown_key: 1\n",
            "allow:\n  bogus: 1\n",
            "allow:\n  ports: ['100-10']\n",
            "!!python/object/apply:os.system ['echo pwned']\n",
        ],
    )
    def test_from_file_errors(self, tmp_path: Path, content: str) -> None:
        path = tmp_path / "scope.yaml"
        path.write_text(content)
        with pytest.raises(ConfigError):
            Scope.from_file(path)

    def test_from_file_missing_directory_and_binary(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError):
            Scope.from_file(tmp_path / "nope.yaml")
        with pytest.raises(ConfigError):
            Scope.from_file(tmp_path)
        binary = tmp_path / "bin.yaml"
        binary.write_bytes(b"\xff\xfe\x00\x00garbage")
        with pytest.raises(ConfigError):
            Scope.from_file(binary)

    def test_from_file_oversized_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "big.yaml"
        path.write_text("allow:\n  domains:\n" + "".join(f"    - h{i}.example.com\n" for i in range(100_000)))
        with pytest.raises(ConfigError, match="too large"):
            Scope.from_file(path)


class TestResolved:
    def test_resolved_ip_outside_scope_rejected(self) -> None:
        guard = guard_for(allow=ScopeRules(domains=["www.example.com"], cidrs=["203.0.113.0/24"]))
        guard.check_target("www.example.com")
        guard.check_resolved("www.example.com", ["203.0.113.10"])
        with pytest.raises(ScopeViolation, match=r"198\.51\.100\.7"):
            guard.check_resolved("www.example.com", ["203.0.113.10", "198.51.100.7"])

    def test_resolved_denied_ip_rejected_even_without_cidr_allow(self) -> None:
        guard = guard_for(allow=domains("www.example.com"), deny=ScopeRules(cidrs=["169.254.0.0/16", "127.0.0.0/8"]))
        guard.check_resolved("www.example.com", ["93.184.216.34"])
        for ip in ("169.254.169.254", "127.0.0.1", "::ffff:127.0.0.1"):
            with pytest.raises(ScopeViolation):
                guard.check_resolved("www.example.com", [ip])

    @pytest.mark.parametrize(
        "ip",
        [
            "127.0.0.1",
            "169.254.169.254",
            "10.1.2.3",
            "192.168.0.1",
            "172.16.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
            "::127.0.0.1",
        ],
    )
    def test_name_only_scope_refuses_non_public_resolution(self, ip: str) -> None:
        guard = ScopeGuard(Scope.single_target("example.com"))
        guard.check_resolved("example.com", ["93.184.216.34"])
        with pytest.raises(ScopeViolation):
            guard.check_resolved("example.com", [ip])

    @pytest.mark.parametrize("ip", ["64:ff9b::7f00:1", "2002:7f00:1::1", "::127.0.0.1", "::ffff:127.0.0.1"])
    def test_wrapped_ipv4_cannot_bypass_deny(self, ip: str) -> None:
        guard = guard_for(
            allow=ScopeRules(domains=["a.example.com"], cidrs=["0.0.0.0/8", "127.0.0.0/8"]),
            deny=ScopeRules(cidrs=["127.0.0.0/8"]),
        )
        with pytest.raises(ScopeViolation, match="deny"):
            guard.check_resolved("a.example.com", [ip])

    def test_explicit_allow_cidr_may_cover_private_space(self) -> None:
        guard = guard_for(allow=ScopeRules(domains=["lab.example.com"], cidrs=["10.0.0.0/8"]))
        guard.check_resolved("lab.example.com", ["10.1.2.3"])

    def test_ip_literal_not_allowed_by_name_only_scope(self) -> None:
        guard = guard_for(allow=domains("example.com", "*.example.com"))
        for bad in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "http://127.0.0.1/", "64:ff9b::7f00:1"):
            with pytest.raises(ScopeViolation):
                guard.check_target(bad)

    def test_resolved_garbage_or_empty_refused(self) -> None:
        guard = guard_for(allow=ScopeRules(domains=["a.example.com"], cidrs=["203.0.113.0/24"]))
        for ips in ([], ["not-an-ip"], [""], ["203.0.113.1%eth0"]):
            with pytest.raises(ScopeViolation):
                guard.check_resolved("a.example.com", ips)


class TestTiersAndPolicy:
    @pytest.mark.parametrize(
        ("flag", "policy", "ok"),
        [(False, False, False), (True, False, False), (False, True, False), (True, True, True)],
    )
    def test_intrusive_needs_flag_and_policy(self, flag: bool, policy: bool, ok: bool) -> None:
        guard = guard_for(allow=domains("example.com"), safety=SafetyPolicy(allow_intrusive=policy), flag=flag)
        guard.check_tier(SafetyTier.PASSIVE)
        guard.check_tier(SafetyTier.SAFE_ACTIVE)
        if ok:
            guard.check_tier(SafetyTier.INTRUSIVE)
        else:
            with pytest.raises(ScopeViolation, match="intrusive"):
                guard.check_tier(SafetyTier.INTRUSIVE)

    @pytest.mark.parametrize(
        ("api", "non_prod", "ok"),
        [(False, False, False), (True, False, False), (False, True, False), (True, True, True)],
    )
    def test_state_changing_needs_non_production(self, api: bool, non_prod: bool, ok: bool) -> None:
        guard = guard_for(safety=SafetyPolicy(allow_state_changing_api=api, non_production=non_prod))
        if ok:
            guard.check_state_changing()
        else:
            with pytest.raises(ScopeViolation):
                guard.check_state_changing()

    def test_ports_allow_and_deny(self) -> None:
        guard = guard_for(
            allow=ScopeRules(domains=["example.com"], ports=["80", "8000-8100"]), deny=ScopeRules(ports=[8080])
        )
        guard.check_port(80)
        guard.check_port(8000)
        for bad in (22, 8080, 0, 65536, -1):
            with pytest.raises(ScopeViolation):
                guard.check_port(bad)

    def test_no_port_rules_allows_any_valid_port(self) -> None:
        guard = guard_for(allow=domains("example.com"))
        guard.check_port(1)
        guard.check_port(65535)
        with pytest.raises(ScopeViolation):
            guard.check_port(0)

    def test_url_default_port_is_checked(self) -> None:
        guard = guard_for(allow=ScopeRules(domains=["example.com"], ports=[443]))
        guard.check_target("https://example.com/")
        with pytest.raises(ScopeViolation):
            guard.check_target("http://example.com/")
        with pytest.raises(ScopeViolation):
            guard.check_target("https://example.com:8443/")


class TestFactories:
    def test_single_target_scope_domain(self) -> None:
        guard = ScopeGuard(Scope.single_target("Example.COM"))
        guard.check_target("example.com")
        guard.check_target("https://example.com/path")
        for bad in ("www.example.com", "example.org", "1.2.3.4"):
            with pytest.raises(ScopeViolation):
                guard.check_target(bad)
        guard.check_tier(SafetyTier.PASSIVE)
        guard.check_tier(SafetyTier.SAFE_ACTIVE)
        with pytest.raises(ScopeViolation):
            guard.check_tier(SafetyTier.INTRUSIVE)
        with pytest.raises(ScopeViolation):  # even with the flag, the scope itself forbids it
            ScopeGuard(Scope.single_target("example.com"), allow_intrusive_flag=True).check_tier(SafetyTier.INTRUSIVE)
        with pytest.raises(ScopeViolation):
            guard.check_state_changing()

    def test_single_target_scope_ip_and_url(self) -> None:
        guard = ScopeGuard(Scope.single_target("192.0.2.7"))
        guard.check_target("192.0.2.7")
        with pytest.raises(ScopeViolation):
            guard.check_target("192.0.2.8")
        by_url = ScopeGuard(Scope.single_target("https://example.com:8443/app"))
        by_url.check_target("example.com")

    def test_single_target_cidr(self) -> None:
        guard = ScopeGuard(Scope.single_target("192.0.2.0/24"))
        guard.check_target("192.0.2.200")
        with pytest.raises(ScopeViolation):
            guard.check_target("192.0.3.1")

    @pytest.mark.parametrize("bad", ["", "   ", "0.0.0.0/0", "http://", "\x00x.com", "a b"])
    def test_single_target_garbage_is_config_error(self, bad: str) -> None:
        with pytest.raises(ConfigError):
            Scope.single_target(bad)

    def test_passive_only_admits_no_target_and_only_passive(self) -> None:
        guard = ScopeGuard(Scope.passive_only())
        guard.check_tier(SafetyTier.PASSIVE)
        for tier in (SafetyTier.SAFE_ACTIVE, SafetyTier.INTRUSIVE):
            with pytest.raises(ScopeViolation):
                guard.check_tier(tier)
        with pytest.raises(ScopeViolation):
            guard.check_target("example.com")


class TestGarbageTargets:
    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "http://",
            "://",
            "a" * 300,
            "a" * 300 + ".example.com",
            "\x00evil.com",
            "evil.com\x00.example.com",
            "example.com\nevil.com",
            "exa mple.com",
            "http://example.com/\x00",
            "http://exa mple.com/",
            "http://example.com:99999/",
            "http://example.com:abc/",
            "http://[::1/",
            "https://" + "a" * 3000,
            "example.com/path",
            "10.0.0.1/33",
            "10.0.0.1/24",  # host bits set in a CIDR
            "fe80::1%eth0",
            "999.1.1.1",
            "‮evil.com",
            "ex​ample.com",
        ],
    )
    def test_empty_or_garbage_target_rejected(self, bad: str) -> None:
        guard = guard_for(allow=ScopeRules(domains=["example.com", "*.example.com"], cidrs=["10.0.0.0/8"]))
        with pytest.raises(ScopeViolation):
            guard.check_target(bad)

    def test_surrounding_whitespace_is_trimmed(self) -> None:
        assert guard_for(allow=domains("example.com")).check_target("  example.com \n").value == "example.com"

    def test_non_string_target_refused(self) -> None:
        with pytest.raises(ScopeViolation):
            guard_for(allow=domains("example.com")).check_target(None)  # type: ignore[arg-type]

    def test_violation_names_the_rule(self) -> None:
        with pytest.raises(ScopeViolation, match="allow"):
            guard_for(allow=domains("example.com")).check_target("other.org")


def test_target_model_is_frozen() -> None:
    target = guard_for(allow=domains("example.com")).check_target("example.com")
    assert isinstance(target, Target)
    with pytest.raises(ValueError):
        target.value = "x"  # type: ignore[misc]


def test_port_range_contains() -> None:
    assert 5 in PortRange.model_validate("1-10")
    assert "5" not in PortRange.model_validate("1-10")


class TestGuardAccessors:
    """Tools read the scope's limits through the guard's public accessors."""

    def test_limits_come_from_the_scope(self) -> None:
        guard = guard_for(allow=domains("example.com"), limits=Limits(requests_per_second=2.5, max_hosts=7))
        assert guard.limits.requests_per_second == 2.5
        assert guard.limits.max_hosts == 7

    def test_default_limits(self) -> None:
        guard = guard_for(allow=domains("example.com"))
        assert guard.limits.requests_per_second == 5
        assert guard.limits.max_hosts == 256

    def test_scope_accessor_returns_the_guarded_scope(self) -> None:
        scope = Scope.single_target("example.com")
        guard = ScopeGuard(scope)
        assert guard.scope is scope
        assert guard.limits is scope.limits

    def test_passive_only_scope_still_has_limits(self) -> None:
        guard = ScopeGuard(Scope.passive_only())
        assert guard.limits.max_hosts >= 1

    def test_accessors_are_read_only(self) -> None:
        guard = guard_for(allow=domains("example.com"))
        with pytest.raises(AttributeError):
            guard.limits = Limits()  # type: ignore[misc]
        with pytest.raises(AttributeError):
            guard.scope = Scope.passive_only()  # type: ignore[misc]

    @pytest.mark.parametrize("bad", [{"max_hosts": 0}, {"requests_per_second": 0}, {"requests_per_second": -1}])
    def test_absurd_limits_are_refused(self, bad: dict[str, float]) -> None:
        with pytest.raises(ValueError):
            Limits(**bad)  # type: ignore[arg-type]


def test_is_network_target_tells_hosts_from_files_and_tokens(tmp_path) -> None:
    """Passive tools take files and tokens as their main input; only hosts are scope-checked."""
    from gva.scope import Target

    log_file = tmp_path / "auth.log"
    log_file.write_text("x\n")
    assert Target.is_network_target("127.0.0.1")
    assert Target.is_network_target("https://a.example.com/x")
    assert not Target.is_network_target(str(log_file))
    assert not Target.is_network_target("/no/such/dir/capture.pcap")
    assert not Target.is_network_target("eyJhbGciOiJub25lIn0." + "a" * 80 + ".")
