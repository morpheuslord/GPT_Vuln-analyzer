import time
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from gva.tools.config_audit.anomalies import FirewallAnalyzer
from gva.tools.config_audit.parsers import IptablesParser

FIXTURES = Path(__file__).parents[2] / "fixtures" / "config"


def analyse(rules: str, policy: str = "ACCEPT", **kwargs):
    text = f"*filter\n:INPUT {policy} [0:0]\n{rules}\nCOMMIT\n"
    return FirewallAnalyzer(**kwargs).analyse(IptablesParser().parse(text))


def kinds(result):
    return {(a.kind, tuple(a.rule_ids)) for a in result.anomalies}


def test_pairwise_shadowing():
    result = analyse("-A INPUT -p tcp -s 10.0.0.0/8 -j ACCEPT\n-A INPUT -p tcp -s 10.2.0.0/16 --dport 80 -j DROP")
    assert ("shadowing", ("filter/INPUT#2", "filter/INPUT#1")) in kinds(result)


def test_pairwise_redundancy_later_rule():
    result = analyse("-A INPUT -p tcp -j DROP\n-A INPUT -p tcp --dport 80 -j DROP", policy="ACCEPT")
    assert ("redundancy", ("filter/INPUT#2", "filter/INPUT#1")) in kinds(result)


def test_redundancy_earlier_rule_same_action_later_superset():
    result = analyse("-A INPUT -p tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp -j ACCEPT", policy="DROP")
    assert ("redundancy", ("filter/INPUT#1", "filter/INPUT#2")) in kinds(result)


def test_earlier_rule_not_redundant_when_opposite_rule_between():
    result = analyse(
        "-A INPUT -p tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp --dport 70:90 -j DROP\n-A INPUT -p tcp -j ACCEPT",
        policy="DROP",
    )
    assert not any(a.kind == "redundancy" and a.rule_ids[0] == "filter/INPUT#1" for a in result.anomalies)


def test_correlation():
    result = analyse("-A INPUT -p tcp -s 10.0.0.0/8 -j DROP\n-A INPUT -p tcp --dport 80 -j ACCEPT")
    assert ("correlation", ("filter/INPUT#2", "filter/INPUT#1")) in kinds(result)


def test_generalisation():
    result = analyse("-A INPUT -p tcp -s 10.1.1.0/24 --dport 23 -j DROP\n-A INPUT -p tcp --dport 20:30 -j ACCEPT")
    assert ("generalisation", ("filter/INPUT#2", "filter/INPUT#1")) in kinds(result)


def test_multi_rule_shadowing_two_halves_cover_later_rule():
    result = analyse(
        "-A INPUT -p tcp --dport 0:1000 -j DROP\n-A INPUT -p tcp --dport 1001:65535 -j DROP\n-A INPUT -p tcp -j ACCEPT"
    )
    hit = [a for a in result.anomalies if a.kind == "shadowing"]
    assert len(hit) == 1 and hit[0].multi_rule
    assert hit[0].rule_ids == ["filter/INPUT#3", "filter/INPUT#1", "filter/INPUT#2"]


def test_different_chains_independent():
    text = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n"
    text += "-A INPUT -p tcp -j DROP\n-A FORWARD -p tcp -j ACCEPT\nCOMMIT\n"
    assert not FirewallAnalyzer().analyse(IptablesParser().parse(text)).anomalies


def test_opaque_rule_never_covers():
    result = analyse("-A INPUT -p tcp -m limit --limit 5/s -j ACCEPT\n-A INPUT -p tcp --dport 80 -j DROP")
    assert not any(a.kind == "shadowing" for a in result.anomalies)


def test_jump_rule_ignored_as_coverer_and_blocks_redundancy():
    result = analyse("-A INPUT -p tcp -j MYCHAIN\n-A INPUT -p tcp --dport 80 -j DROP", policy="ACCEPT")
    assert not result.anomalies
    blocked = analyse("-A INPUT -p tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp -j MYCHAIN", policy="ACCEPT")
    assert not blocked.anomalies


def test_no_false_positive_disjoint_rules():
    rules = "-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 80 -j DROP\n-A INPUT -p udp -j DROP"
    assert not analyse(rules, policy="REJECT").anomalies


def test_policy_default_makes_trailing_accept_redundant():
    rule = "-A INPUT -p tcp --dport 80 -j ACCEPT"
    assert ("redundancy", ("filter/INPUT#1",)) in kinds(analyse(rule, policy="ACCEPT"))
    assert not analyse(rule, policy="DROP").anomalies


def test_fixture_with_known_anomalies():
    result = FirewallAnalyzer().analyse(IptablesParser().parse((FIXTURES / "iptables-anomalies.rules").read_text()))
    found = kinds(result)
    assert ("generalisation", ("filter/INPUT#2", "filter/INPUT#1")) in found
    assert ("shadowing", ("filter/INPUT#4", "filter/INPUT#3")) in found
    assert ("correlation", ("filter/INPUT#6", "filter/INPUT#5")) in found
    assert ("redundancy", ("filter/INPUT#7", "filter/INPUT#3")) in found


def test_chain_over_limit_skipped_with_reason():
    rules = "\n".join(f"-A INPUT -p tcp --dport {1 + n % 60000} -j DROP" for n in range(4000))
    result = analyse(rules, max_rules_per_chain=3000)
    assert not result.anomalies and "skipped" in result.skipped[0]


def test_hundred_thousand_rules_bounded_time():
    lines = [
        f"-A INPUT -s 10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}/32 -p tcp --dport 22 -j DROP"
        for n in range(100_000)
    ]
    start = time.monotonic()
    result = analyse("\n".join(lines))
    assert time.monotonic() - start < 30
    assert result.skipped and not result.anomalies


def test_many_large_chains_stop_at_the_work_budget():
    chains = [f":C{c} - [0:0]" for c in range(40)]
    rules = [f"-A C{c} -p tcp -s 10.0.{n % 250}.0/24 --dport {n} -j {'DROP' if n % 3 else 'ACCEPT'}"
             for c in range(40) for n in range(1, 1500)]  # fmt: skip
    text = "*filter\n" + "\n".join(chains + rules) + "\nCOMMIT\n"
    start = time.monotonic()
    result = FirewallAnalyzer(max_work=200_000).analyse(IptablesParser().parse(text))
    assert time.monotonic() - start < 30
    budget_notes = [s for s in result.skipped if "work budget" in s]
    assert budget_notes and any("skipped" in s for s in budget_notes)


def test_anomalies_found_before_the_budget_ran_out_are_kept():
    rules = "-A INPUT -p tcp -j DROP\n-A INPUT -p tcp --dport 80 -j DROP\n" + "\n".join(
        f"-A INPUT -p udp --dport {n} -j ACCEPT" for n in range(1, 400)
    )
    result = analyse(rules, max_work=2_000)
    assert ("redundancy", ("filter/INPUT#2", "filter/INPUT#1")) in kinds(result)
    assert any("work budget" in s for s in result.skipped)


def test_piece_budget_is_reported_not_raised():
    # Holes in one dimension merge into a single multi-range box, so each hole pairs a source with a port
    # to make the later ACCEPT rule break into many fragments.
    holes = "\n".join(f"-A INPUT -p tcp -s 10.0.{n}.0/24 --dport {n * 2} -j DROP" for n in range(60))
    result = analyse(holes + "\n-A INPUT -p tcp -j ACCEPT", max_pieces=5)
    assert any("too many fragments" in s for s in result.skipped)


def test_anomaly_limit():
    rules = "\n".join(["-A INPUT -p tcp -j DROP"] + [f"-A INPUT -p tcp --dport {n} -j ACCEPT" for n in range(1, 30)])
    result = analyse(rules, max_anomalies=5)
    assert len(result.anomalies) == 5 and any("anomaly limit" in s for s in result.skipped)


@settings(max_examples=25, deadline=None)
@given(st.sets(st.integers(1, 65000), min_size=1, max_size=30))
def test_property_no_anomaly_when_all_boxes_disjoint(ports):
    rules = "\n".join(f"-A INPUT -p tcp --dport {p} -j {'DROP' if p % 2 else 'ACCEPT'}" for p in sorted(ports))
    assert not [a for a in analyse(rules, policy="REJECT").anomalies if a.kind != "redundancy"]
