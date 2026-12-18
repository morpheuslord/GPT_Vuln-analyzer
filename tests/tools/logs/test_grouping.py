from gva.tools.logs.grouping import ActionGrouper
from gva.tools.logs.records import LogRecord


def eve(
    line: int, ts: float | None, cid: str | None = "1:A=", sig: str = "ET X", src: str = "192.0.2.1", sev: int = 2
) -> LogRecord:
    return LogRecord(line_no=line, source_file="eve.json", kind="eve_alert", ts=ts, src_ip=src, dst_ip="198.51.100.1",
                     community_id=cid, signature=sig, signature_id=1, sev_hint=sev)  # fmt: skip


def sys(line: int, ts: float | None, host: str = "web01", program: str = "sshd") -> LogRecord:
    return LogRecord(line_no=line, source_file="s.log", kind="syslog", ts=ts, host=host, program=program, message="m")


def test_same_community_id_groups_across_record_kinds() -> None:
    g = ActionGrouper(300)
    g.add(eve(1, 100.0), None)
    g.add(LogRecord(line_no=2, source_file="conn.log", kind="zeek", ts=101.0, community_id="1:A=", uid="C1"), None)
    (group,) = g.groups()
    assert group.key_kind == "community_id" and group.count == 2 and group.files == ["eve.json", "conn.log"]


def test_uid_groups_zeek_records() -> None:
    g = ActionGrouper(300)
    for i in range(3):
        g.add(LogRecord(line_no=i, source_file="c", kind="zeek", ts=float(i), uid="Cx"), None)
    assert [x.key_kind for x in g.groups()] == ["uid"]


def test_time_window_boundary() -> None:
    g = ActionGrouper(300)
    g.add(eve(1, 0.0), None)
    g.add(eve(2, 300.0), None)  # gap equals the window: same group
    g.add(eve(3, 601.0), None)  # gap 301: new group
    assert [x.count for x in g.groups()] == [2, 1]


def test_records_without_timestamps_group_untimed() -> None:
    g = ActionGrouper(300)
    g.add(sys(1, None), None)
    g.add(sys(2, None), None)
    (group,) = g.groups()
    assert group.untimed and group.count == 2 and group.start_ts is None


def test_syslog_groups_by_host_and_counts_categories() -> None:
    g = ActionGrouper(300)
    for i in range(12):
        g.add(sys(i, float(i)), "auth_failure")
    g.add(sys(99, 20.0), "auth_success")
    g.add(sys(100, 21.0, host="db01"), None, known=False)
    web, db = g.groups()
    assert web.categories == {"auth_failure": 12, "auth_success": 1} and web.success_after_failure
    assert db.unseen == 1 and db.key == "db01"


def test_group_count_matches_records_added() -> None:
    g = ActionGrouper(10)
    n = 0
    for i in range(500):
        g.add(sys(i, float(i * 7), host=f"h{i % 9}"), None)
        n += 1
    assert sum(x.count for x in g.groups()) == n


def test_ids_are_sequential_and_line_numbers_bounded() -> None:
    g = ActionGrouper(300)
    for i in range(1000):
        g.add(sys(i, float(i)), None)
    (group,) = g.groups()
    assert group.group_id == "g1" and len(group.first_lines) == 20 and group.last_line == 999


def test_ten_thousand_distinct_keys_and_cap() -> None:
    g = ActionGrouper(300)
    g.MAX_GROUPS = 1000
    for i in range(10_000):
        g.add(sys(i, 1.0, host=f"host{i}"), None)
    groups = g.groups()
    assert len(groups) == 1001 and sum(x.count for x in groups) == 10_000
    assert any(x.key_kind == "overflow" for x in groups)


def test_top_sev_hint_is_most_severe() -> None:
    g = ActionGrouper(300)
    g.add(eve(1, 1.0, sev=3), None)
    g.add(eve(2, 2.0, sev=1), None)
    assert g.groups()[0].top_sev_hint == 1
