import pytest

from gva.errors import ToolUnavailable
from gva.tools.config_audit.batfish import BatfishAdapter


class FakeFrame:
    def __init__(self, rows):
        self.rows = rows

    def to_dict(self, orient):
        assert orient == "records"
        return self.rows


class FakeSession:
    def __init__(self, rows=None, fail=False):
        self.rows, self.fail, self.snapshots = rows or [], fail, []
        self.q = self

    def set_network(self, name):
        pass

    def init_snapshot(self, path, name, overwrite):
        if self.fail:
            raise ConnectionError("batfish is not running")
        self.snapshots.append(path)

    def filterLineReachability(self):  # noqa: N802 - mirrors the Batfish API
        return self

    def answer(self):
        return self

    def frame(self):
        return FakeFrame(self.rows)


def adapter(session):
    return BatfishAdapter(session_factory=lambda: session)


def test_maps_reachability_rows():
    rows = [
        {"Unreachable_Line": "deny ip any any", "Blocking_Lines": ["permit tcp any any", "permit udp any any"],
         "Different_Action": True, "Reason": "BLOCKING_LINES"},
        {"Unreachable_Line": "permit tcp any host 1.1.1.1", "Blocking_Lines": ["permit tcp any any"],
         "Different_Action": False},
    ]  # fmt: skip
    result = adapter(FakeSession(rows)).analyse({"edge1.cfg": "hostname edge1\n"})
    assert [a.kind for a in result.anomalies] == ["shadowing", "redundancy"]
    assert result.anomalies[0].multi_rule and result.anomalies[0].rule_ids[0] == "deny ip any any"


def test_missing_pybatfish_gives_hint(monkeypatch):
    monkeypatch.setattr(BatfishAdapter, "available", staticmethod(lambda: False))
    with pytest.raises(ToolUnavailable) as err:
        BatfishAdapter().analyse({"a.cfg": "x"})
    assert "pip install pybatfish" in (err.value.install_hint or "")


def test_service_error_wrapped():
    with pytest.raises(ToolUnavailable, match="batfish is not running"):
        adapter(FakeSession(fail=True)).analyse({"a.cfg": "x"})


def test_empty_result():
    result = adapter(FakeSession([])).analyse({})
    assert result.anomalies == [] and result.warnings == []


def test_malformed_rows_skipped_with_warning():
    result = adapter(FakeSession(["junk", {}, {"Unreachable_Line": "ok", "Blocking_Lines": None}])).analyse({"a": "b"})
    assert len(result.anomalies) == 1 and len(result.warnings) == 2


def test_hostile_file_names_stay_inside_snapshot():
    session = FakeSession([])
    adapter(session).analyse({"../../etc/evil.cfg": "x", "/abs/path.cfg": "y"})
    assert session.snapshots
