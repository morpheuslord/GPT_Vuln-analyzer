from pathlib import Path

from gva.tools.config_audit.parsers import IptablesParser, NftablesParser, detect_format
from gva.tools.config_audit.spaces import IntervalSet

FIXTURES = Path(__file__).parents[2] / "fixtures" / "config"


def parse(text: str):
    return NftablesParser().parse(text)


def test_nft_basic():
    policy = parse((FIXTURES / "nftables-basic.nft").read_text())
    chain = policy.chains[("inet-filter", "input")]
    assert [r.action for r in chain.rules] == ["accept", "accept", "accept", "accept", "drop", "accept", "drop"]
    assert chain.rules[2].box.dim("dport") == IntervalSet.of((22, 22))
    assert chain.rules[2].rule_id == "inet-filter/input#3"


def test_nft_sets_and_ranges():
    rules = (
        parse("table ip t { chain c { tcp dport { 22, 80-90 } accept\n udp sport != 53 drop } }")
        .chains[("ip-t", "c")]
        .rules
    )
    assert rules[0].box.dim("dport") == IntervalSet.of((22, 22), (80, 90))
    assert rules[0].box.dim("proto") == IntervalSet.of((6, 6))
    assert not rules[1].box.dim("sport").subset_of(IntervalSet.of((53, 53)))
    assert 53 not in {n for lo, hi in rules[1].box.dim("sport").ranges for n in (lo, hi)}


def test_nft_policy_and_hook():
    policy = parse((FIXTURES / "nftables-basic.nft").read_text())
    assert policy.chains[("inet-filter", "input")].policy == "drop"
    assert policy.chains[("inet-filter", "forward")].policy == "accept"


def test_nft_opaque_and_unmodelled_values():
    chain = parse((FIXTURES / "nftables-basic.nft").read_text()).chains[("inet-filter", "input")]
    assert chain.rules[4].opaque  # set reference
    assert chain.rules[5].opaque  # icmp type + limit
    assert not chain.rules[3].opaque  # counter and comment are understood
    assert chain.rules[6].action == "drop" and not chain.rules[6].opaque


def test_nft_unbalanced_braces_warns_not_crashes():
    policy = parse("table inet f {\n chain input {\n tcp dport 22 accept\n")
    assert policy.warnings
    assert policy.rule_count == 1


def test_nft_garbage_and_empty():
    assert parse("").rule_count == 0
    assert parse("}}}{{{;;;\x00 table").rule_count == 0
    assert parse("table inet f { chain c { tcp dport 99999 accept } }").chains[("inet-f", "c")].rules[0].opaque


def test_nft_hash_inside_quotes_is_not_a_comment():
    rule = parse('table ip t { chain c { tcp dport 22 comment "see #42" accept } }').chains[("ip-t", "c")].rules[0]
    assert rule.action == "accept" and not rule.opaque


def test_nft_reject_with_modifier():
    rule = parse("table ip t { chain c { tcp dport 22 reject with tcp reset } }").chains[("ip-t", "c")].rules[0]
    assert rule.verdict == "deny" and not rule.opaque


def test_detect_format_variants():
    assert detect_format((FIXTURES / "iptables-basic.rules").read_text()) == "iptables"
    assert detect_format((FIXTURES / "nftables-basic.nft").read_text()) == "nftables"
    assert detect_format("PermitRootLogin no\nPort 22\n") == "sshd"
    assert detect_format("") == "unknown"
    assert detect_format("hello world \x00\x01") == "unknown"
    assert IptablesParser().parse("").rule_count == 0
