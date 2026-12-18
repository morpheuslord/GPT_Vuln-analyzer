import itertools
import math

from hypothesis import given
from hypothesis import strategies as st

from gva.tools.geo.consensus import GeoConsensus
from gva.tools.geo.models import GeoReading


def reading(source, cc="DE", city="Frankfurt", lat=50.11, lon=8.68):
    return GeoReading(source=source, country_code=cc, city=city, lat=lat, lon=lon)


consensus = GeoConsensus()


def test_two_agree_city():
    verdict = consensus.decide([reading("a"), reading("b", city="Frankfurt am Main", lat=50.12, lon=8.69)])
    assert verdict.level == "city" and verdict.city == "Frankfurt" and (verdict.lat, verdict.lon) == (50.11, 8.68)
    assert verdict.agreeing == ["a", "b"]


def test_two_same_country_different_city_drops_to_country():
    verdict = consensus.decide([reading("a"), reading("b", city="Munich", lat=48.13, lon=11.58)])
    assert verdict.level == "country" and verdict.lat is None and verdict.city is None and verdict.reasons


def test_coordinates_far_apart_same_name_drops_to_country():
    assert consensus.decide([reading("a"), reading("b", lat=40.0, lon=-3.0)]).level == "country"


def test_country_disagreement_none():
    verdict = consensus.decide([reading("a"), reading("b", cc="US")])
    assert verdict.level == "none" and verdict.country_code is None and verdict.disagreeing == ["a", "b"]


def test_three_sources_majority_country_without_city_from_dissenter():
    verdict = consensus.decide([reading("a", cc="US", city="Ashburn", lat=39.0, lon=-77.5), reading("b"), reading("c")])
    assert verdict.country_code == "DE" and verdict.disagreeing == ["a"] and verdict.level == "city"


def test_three_way_split_is_none():
    assert consensus.decide([reading("a"), reading("b", cc="US"), reading("c", cc="FR")]).level == "none"


def test_single_source_and_zero_sources_none():
    assert consensus.decide([reading("a")]).level == "none"
    assert consensus.decide([]).level == "none"


def test_sources_without_country_do_not_count():
    assert consensus.decide([reading("a"), GeoReading(source="b")]).level == "none"


def test_null_island_discarded_so_only_country_agrees():
    verdict = consensus.decide([reading("a"), reading("b", lat=0, lon=0)])
    assert verdict.level == "country"


def test_swapped_lat_lon_disagrees():
    assert consensus.decide([reading("a"), reading("b", lat=8.68, lon=50.11)]).level == "country"


def test_city_name_case_and_diacritics():
    verdict = consensus.decide(
        [reading("a", city="Zürich", lat=47.37, lon=8.54), reading("b", city="zurich", lat=47.38, lon=8.55)]
    )
    assert verdict.level == "city"


def test_missing_city_name_still_matches_on_coordinates():
    verdict = consensus.decide([reading("a", city=None), reading("b")])
    assert verdict.level == "city" and verdict.city == "Frankfurt"


def test_custom_min_sources():
    assert GeoConsensus(min_sources=3).decide([reading("a"), reading("b")]).level == "none"


# Hypothesis no longer mixes bounds with NaN/infinity in one strategy, so the odd values are added separately.
odd_floats = st.sampled_from([math.nan, math.inf, -math.inf])
reading_strategy = st.builds(
    GeoReading,
    source=st.sampled_from(["a", "b", "c", "d"]),
    country_code=st.sampled_from(["DE", "US", "FR", None]),
    city=st.sampled_from(["Frankfurt", "Munich", "Paris", None]),
    lat=st.floats(-100, 100) | odd_floats,
    lon=st.floats(-200, 200) | odd_floats,
)


@given(st.lists(reading_strategy, max_size=5))
def test_output_values_always_from_inputs(readings):
    verdict = consensus.decide(readings)
    if verdict.country_code:
        assert verdict.country_code in {r.country_code for r in readings}
    if verdict.lat is not None:
        assert (verdict.lat, verdict.lon) in {(r.lat, r.lon) for r in readings}
    if verdict.city:
        assert verdict.city in {r.city for r in readings}
    assert verdict.level != "city" or verdict.lat is not None


@given(st.lists(reading_strategy, min_size=2, max_size=4))
def test_level_is_order_independent(readings):
    levels = {consensus.decide(list(p)).level for p in itertools.permutations(readings)}
    assert len(levels) == 1
