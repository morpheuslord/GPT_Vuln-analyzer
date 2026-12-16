"""OCSF 1.1.0 models: ids, bounds, unknown fields, dispatch and the attribute dictionary."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from gva.ingest.ocsf import (
    CLASSES,
    MAX_TIME_MS,
    RAW_DATA_MAX,
    AccountChange,
    ApiActivity,
    AttributeDictionary,
    Authentication,
    BaseEvent,
    DetectionFinding,
    DnsActivity,
    HttpActivity,
    NetworkActivity,
    ProcessActivity,
    validate_event,
)

T = 1_765_843_200_000  # 2025-12-16 in epoch ms


def test_type_uid_computed_and_checked() -> None:
    event = Authentication(time=T, activity_id=1)
    assert (event.class_uid, event.category_uid, event.type_uid) == (3002, 3, 300201)
    assert ApiActivity(time=T).type_uid == 600300
    with pytest.raises(ValidationError):
        Authentication(time=T, activity_id=1, type_uid=300202)
    with pytest.raises(ValidationError):
        Authentication(time=T, class_uid=4001)
    with pytest.raises(ValidationError):
        Authentication(time=T, category_uid=6)


@pytest.mark.parametrize(
    ("cls", "uid", "category"),
    [
        (BaseEvent, 0, 0),
        (ProcessActivity, 1007, 1),
        (DetectionFinding, 2004, 2),
        (AccountChange, 3001, 3),
        (Authentication, 3002, 3),
        (NetworkActivity, 4001, 4),
        (HttpActivity, 4002, 4),
        (DnsActivity, 4003, 4),
        (ApiActivity, 6003, 6),
    ],
)
def test_each_class_minimal_valid(cls: Any, uid: int, category: int) -> None:
    event = cls(time=0)
    assert (event.class_uid, event.category_uid) == (uid, category)
    assert event.metadata.version == "1.1.0"
    assert event.unmapped == {} and event.observables == []
    assert CLASSES[uid] is cls


def test_time_is_required() -> None:
    with pytest.raises(ValidationError):
        ApiActivity()  # type: ignore[call-arg]


def test_unknown_fields_rejected_except_unmapped() -> None:
    with pytest.raises(ValidationError):
        ApiActivity(time=T, surprise="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        ApiActivity.model_validate({"time": T, "api": {"operation": "x", "evil": 1}})
    event = ApiActivity(time=T, unmapped={"anything": {"nested": [1, "two", None]}, "": True})
    assert event.unmapped["anything"] == {"nested": [1, "two", None]}


@pytest.mark.parametrize("bad", [-1, MAX_TIME_MS + 1, 32503680000000, 10**30])
def test_time_bounds(bad: int) -> None:
    with pytest.raises(ValidationError):
        NetworkActivity(time=bad)
    with pytest.raises(ValidationError):
        NetworkActivity(time=T, start_time=bad)


def test_time_edges_accepted() -> None:
    assert NetworkActivity(time=0).time == 0
    assert NetworkActivity(time=MAX_TIME_MS).time == MAX_TIME_MS


@pytest.mark.parametrize("bad", [-1, 7, 98, 100])
def test_severity_bounds(bad: int) -> None:
    with pytest.raises(ValidationError):
        BaseEvent(time=T, severity_id=bad)
    assert BaseEvent(time=T, severity_id=99).severity_id == 99


@pytest.mark.parametrize(
    "endpoint",
    [{"ip": "999.1.1.1"}, {"ip": "not-an-ip"}, {"port": -1}, {"port": 65536}, {"ip": "10.0.0.1; DROP TABLE"}],
)
def test_port_and_ip_validation(endpoint: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        NetworkActivity.model_validate({"time": T, "src_endpoint": endpoint})


def test_good_endpoints() -> None:
    event = NetworkActivity.model_validate(
        {"time": T, "src_endpoint": {"ip": "2001:db8::1", "port": 0}, "dst_endpoint": {"ip": "10.0.0.1", "port": 65535}}
    )
    assert str(event.src_endpoint.ip) == "2001:db8::1"  # type: ignore[union-attr]
    assert event.dst_endpoint.port == 65535  # type: ignore[union-attr]


def test_raw_data_capped() -> None:
    event = BaseEvent(time=T, raw_data="x" * (RAW_DATA_MAX * 3))
    assert event.raw_data is not None
    assert len(event.raw_data) < RAW_DATA_MAX + 32 and event.raw_data.endswith("[truncated]")
    assert BaseEvent(time=T, raw_data="short").raw_data == "short"


def test_metadata_version_pinned() -> None:
    with pytest.raises(ValidationError):
        BaseEvent.model_validate({"time": T, "metadata": {"version": "1.3.0"}})


def test_dns_class_alias() -> None:
    event = DnsActivity.model_validate({"time": T, "query": {"hostname": "example.com", "class": "IN"}})
    assert event.query is not None and event.query.class_ == "IN"
    assert event.model_dump(by_alias=True)["query"]["class"] == "IN"


@pytest.mark.parametrize("uid", [None, "3002", 3002.0, True, 9999, -1])
def test_validate_event_dispatch_and_unknown_class(uid: Any) -> None:
    with pytest.raises(ValueError):
        validate_event({"class_uid": uid, "time": T})


def test_validate_event_picks_class() -> None:
    event = validate_event({"class_uid": 4003, "time": T, "query": {"hostname": "a.b"}})
    assert isinstance(event, DnsActivity)
    with pytest.raises(ValidationError):
        validate_event({"class_uid": 4003, "time": T, "api": {"operation": "x"}})


def test_attribute_dictionary_paths() -> None:
    dictionary = AttributeDictionary.for_classes([6003])
    paths = {e.path for e in dictionary.entries}
    for path in ("api.operation", "actor.user.name", "src_endpoint.ip", "cloud.region", "time", "status"):
        assert path in paths and dictionary.has(path, 6003)
    for path in ("class_uid", "category_uid", "type_uid", "raw_data", "unmapped", "metadata.version"):
        assert path not in paths
    assert not dictionary.has("api.operation", 3002)
    assert not dictionary.has("query.hostname", 6003)
    assert max(p.count(".") for p in paths) <= AttributeDictionary.MAX_DEPTH - 1
    assert "actor.user.account.uid" in paths


def test_attribute_dictionary_types_and_alias() -> None:
    entries = {e.path: e for e in AttributeDictionary.for_classes([4003, 4001]).entries}
    assert entries["src_endpoint.ip"].type_name == "IPvAnyAddress"
    assert entries["src_endpoint.port"].type_name == "int"
    assert "query.class" in entries and "query.class_" not in entries


def test_attribute_dictionary_multi_and_unknown() -> None:
    dictionary = AttributeDictionary.for_classes([3002, 3002, 4001])
    assert {e.class_uid for e in dictionary.entries} == {3002, 4001}
    assert AttributeDictionary.for_classes([]).entries == []
    with pytest.raises(ValueError):
        AttributeDictionary.for_classes([1234])


def test_dictionary_descriptions_nonempty() -> None:
    for entry in AttributeDictionary.for_classes(CLASSES).entries:
        assert entry.description.strip(), entry.path


ips = st.one_of(st.ip_addresses(v=4), st.ip_addresses(v=6)).map(str)
ports = st.integers(min_value=0, max_value=65535)


@given(
    src=ips,
    dst=ips,
    sport=ports,
    dport=ports,
    time=st.integers(min_value=0, max_value=MAX_TIME_MS),
    size=st.integers(min_value=0, max_value=2**62),
)
def test_property_roundtrip(src: str, dst: str, sport: int, dport: int, time: int, size: int) -> None:
    event = NetworkActivity.model_validate(
        {
            "time": time,
            "activity_id": 6,
            "src_endpoint": {"ip": src, "port": sport},
            "dst_endpoint": {"ip": dst, "port": dport},
            "traffic": {"bytes": size, "packets": 1},
        }
    )
    assert NetworkActivity.model_validate(event.model_dump()) == event
    assert NetworkActivity.model_validate_json(event.model_dump_json()) == event
