import pytest
from hypothesis import given
from hypothesis import strategies as st

from gva.tools.config_audit.spaces import Box, IntervalSet

small = st.tuples(st.integers(0, 40), st.integers(0, 40)).map(lambda t: (min(t), max(t)))
sets = st.lists(small, max_size=4).map(lambda r: IntervalSet.of(*r))


def members(s: IntervalSet) -> set[int]:
    return {n for lo, hi in s.ranges for n in range(lo, hi + 1)}


def test_interval_normalises_overlaps():
    assert IntervalSet.of((5, 9), (1, 3), (4, 4), (8, 12)).ranges == ((1, 12),)


def test_subtract_and_complement():
    a = IntervalSet.of((0, 10))
    assert a.subtract(IntervalSet.of((3, 4))).ranges == ((0, 2), (5, 10))
    assert IntervalSet.of((3, 4)).complement((0, 10)).ranges == ((0, 2), (5, 10))


def test_empty_and_inverted_ranges_rejected():
    with pytest.raises(ValueError):
        IntervalSet.of((5, 1))
    assert IntervalSet.of().is_empty
    assert IntervalSet().subtract(IntervalSet.of((1, 2))).is_empty


@given(sets, sets)
def test_set_algebra_matches_python_sets(a, b):
    assert members(a.intersect(b)) == members(a) & members(b)
    assert members(a.subtract(b)) == members(a) - members(b)
    assert members(a.union(b)) == members(a) | members(b)
    assert a.subset_of(b) == (members(a) <= members(b))


def small_box(sport: IntervalSet, dport: IntervalSet) -> Box:
    return Box.with_dims(sport=sport, dport=dport)


@given(sets, sets, sets, sets)
def test_box_subtract_pieces_are_disjoint_and_cover_difference(a1, a2, b1, b2):
    a, b = small_box(a1, a2), small_box(b1, b2)
    pieces = a.subtract(b)
    for i, p in enumerate(pieces):
        assert not p.is_empty
        assert p.subset_of(a)
        assert not p.overlaps(b)
        for q in pieces[i + 1 :]:
            assert not p.overlaps(q)
    covered = {(x, y) for p in pieces for x in members(p.dim("sport")) for y in members(p.dim("dport"))}
    expected = {
        (x, y)
        for x in members(a1)
        for y in members(a2)
        if not (x in members(b1) and y in members(b2))
    }
    assert covered == expected


def test_subset_and_overlap():
    big = Box.with_dims(dport=IntervalSet.of((0, 100)))
    small = Box.with_dims(dport=IntervalSet.of((10, 20)))
    assert small.subset_of(big) and not big.subset_of(small)
    assert big.overlaps(small)
    assert not small.overlaps(Box.with_dims(dport=IntervalSet.of((50, 60))))
    with pytest.raises(ValueError):
        Box.with_dims(bogus=IntervalSet.of((1, 1)))


def test_subtract_all_budget():
    covers = [Box.with_dims(dport=IntervalSet.of((i * 2, i * 2))) for i in range(50)]
    assert Box.subtract_all([Box.universe()], covers, max_pieces=10) is None
    assert Box.subtract_all([Box.universe()], covers[:2], max_pieces=10) is not None
