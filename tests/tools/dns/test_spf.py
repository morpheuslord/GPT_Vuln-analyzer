from hypothesis import given
from hypothesis import strategies as st

from gva.tools.dns.spf import SpfParser

P = SpfParser()


def run(top: str, *, txt: dict | None = None, hosts: dict | None = None, domain: str = "example.com"):
    data = {"txt": {domain: [top] if isinstance(top, str) else top, **(txt or {})}, "hosts": hosts or {}}
    return P.evaluate(domain, data)


def test_simple_record_hard_fail():
    a = run("v=spf1 ip4:192.0.2.0/24 -all")
    assert a.present and a.all_qualifier == "-" and a.lookups == 0
    assert a.ip4_addresses == 256 and not a.over_limit


def test_include_counts_and_includes_recorded():
    a = run("v=spf1 include:_spf.g.com -all", txt={"_spf.g.com": ["v=spf1 ip4:10.0.0.1 ~all"]})
    assert a.lookups == 1 and a.includes == ["_spf.g.com"] and a.all_qualifier == "-"


def test_exactly_ten_lookups_ok_and_eleven_fails():
    inc10 = " ".join(f"include:i{n}.x" for n in range(10))
    txt = {f"i{n}.x": ["v=spf1 -all"] for n in range(11)}
    assert not run(f"v=spf1 {inc10} -all", txt=txt).over_limit
    assert run(f"v=spf1 {inc10} include:i10.x -all", txt=txt).over_limit


def test_nested_lookups_are_summed():
    txt = {"a.x": ["v=spf1 include:b.x mx a -all"], "b.x": ["v=spf1 exists:%{i}.z.x ptr -all"]}
    a = run("v=spf1 include:a.x -all", txt=txt)
    # include a.x, include b.x, mx, a, exists, ptr
    assert a.lookups == 6 and a.uses_ptr


def test_ip_and_all_do_not_count():
    assert run("v=spf1 ip4:1.2.3.4 ip6:2001:db8::/32 -all").lookups == 0


def test_redirect_counts_and_gives_all_of_target():
    a = run("v=spf1 redirect=_spf.x", txt={"_spf.x": ["v=spf1 ip4:1.1.1.1 ~all"]})
    assert a.lookups == 1 and a.all_qualifier == "~"


def test_redirect_ignored_when_all_present():
    a = run("v=spf1 -all redirect=_spf.x", txt={"_spf.x": ["v=spf1 +all"]})
    assert a.all_qualifier == "-" and a.lookups == 0


def test_void_lookups_counted():
    a = run(
        "v=spf1 a:gone.x mx:gone2.x include:nx.x -all",
        txt={"nx.x": None},
        hosts={"a:gone.x": False, "mx:gone2.x": False},
    )
    assert a.void_lookups == 3


def test_include_loop_terminates():
    txt = {"a.x": ["v=spf1 include:b.x -all"], "b.x": ["v=spf1 include:a.x -all"]}
    a = run("v=spf1 include:a.x -all", txt=txt)
    assert a.loop


def test_depth_bomb_stops():
    txt = {f"d{n}.x": [f"v=spf1 include:d{n + 1}.x -all"] for n in range(60)}
    a = run("v=spf1 include:d0.x -all", txt=txt)
    assert a.truncated and a.lookups <= 12


def test_qualifier_grading():
    for text, q in [
        ("v=spf1 +all", "+"),
        ("v=spf1 all", "+"),
        ("v=spf1 ?all", "?"),
        ("v=spf1 ~all", "~"),
        ("v=spf1 -all", "-"),
        ("v=spf1 ip4:1.1.1.1", None),
    ]:
        assert run(text).all_qualifier == q


def test_missing_multiple_and_foreign_records():
    assert not run(["google-site-verification=abc"]).present
    two = run(["v=spf1 -all", "v=spf1 +all"])
    assert two.multiple_records and two.all_qualifier is None
    assert not run(["v=spf2.0/pra -all"]).present
    assert run(["V=SPF1 -ALL"]).present


def test_mixed_case_and_whitespace():
    a = run("v=spf1   IP4:192.0.2.1   INCLUDE:X.Y   -ALL", txt={"x.y": ["v=spf1 -all"]})
    assert a.lookups == 1 and a.all_qualifier == "-"


def test_syntax_errors_reported_not_raised():
    a = run("v=spf1 bogus:foo ip4:999.1.1.1 ip4:1.2.3.4/99 ip6:1.2.3.4 include: !!! -all")
    assert len(a.errors) >= 5 and a.all_qualifier == "-"


def test_huge_ranges_counted_exactly():
    a = run("v=spf1 ip4:0.0.0.0/0 ip6:::/0 -all")
    assert a.ip4_addresses == 2**32 and a.ip6_addresses == 2**128


def test_absurdly_long_record_is_bounded():
    a = run("v=spf1 " + " ".join(f"ip4:10.0.{n % 256}.1" for n in range(100000)) + " -all")
    assert a.present and a.ip4_addresses <= SpfParser.MAX_TERMS


def test_targets_lists_fetches_and_skips_macros():
    got = P.targets("v=spf1 include:a.x redirect=b.x mx a:c.x/24 exists:%{i}.z include:%{d}.q -all", "example.com")
    assert ("txt", "a.x") in got and ("txt", "b.x") in got
    assert ("mx", "example.com") in got and ("a", "c.x") in got
    assert all("%" not in d for _, d in got)


def test_unfetched_target_marks_truncated():
    assert run("v=spf1 include:unknown.x -all").truncated


@given(st.text(max_size=300))
def test_parser_never_raises(text):
    P.parse(text)
    run(text)
