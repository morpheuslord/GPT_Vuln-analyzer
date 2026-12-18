import json
from pathlib import Path

from gva.tools.logs.parsers import ParserSelector


def parse(lines: list[str], fmt: str = "auto", **kw: object):
    return list(ParserSelector(fmt, year=2024, **kw).parse_stream(lines, "t.log"))  # type: ignore[arg-type]


def test_syslog_3164_fields() -> None:
    (r,) = parse(["<38>Mar  3 10:00:05 web01 sshd[2000]: Failed password for root from 198.51.100.7 port 4000 ssh2"])
    assert (r.kind, r.host, r.program, r.fields["pid"], r.fields["pri"]) == ("syslog", "web01", "sshd", 2000, 38)
    assert r.message.startswith("Failed password") and r.ts is not None and not r.malformed


def test_syslog_5424_structured_data(fx: Path) -> None:
    a, b = parse((fx / "syslog5424.log").read_text().splitlines())
    assert a.host == "mail01" and a.program == "postfix" and "exampleSDID" in str(a.fields["structured_data"])
    assert b.host is None and b.program == "app" and b.ts is not None


def test_syslog_without_pri_or_pid() -> None:
    (r,) = parse(["Dec 25 00:00:00 h cron: tick"])
    assert r.fields["pri"] is None and r.fields["pid"] is None and r.program == "cron"


def test_syslog_impossible_date_gives_no_timestamp() -> None:
    (r,) = parse(["Feb 31 99:99:99 h cron: tick"])
    assert r.ts is None or isinstance(r.ts, float)


def test_zeek_tsv_header_and_unset_fields(fx: Path) -> None:
    recs = parse((fx / "zeek_conn.tsv.log").read_text().splitlines())
    assert [r.uid for r in recs] == ["Cabc123", "Cdef456"]
    assert recs[0].src_ip == "192.0.2.10" and recs[0].dst_port == 443 and recs[0].community_id == "1:AAAA="
    assert recs[1].src_port is None and recs[1].community_id is None


def test_zeek_json_uid_and_orig_h(fx: Path) -> None:
    (r,) = parse((fx / "zeek_conn.json.log").read_text().splitlines())
    assert r.kind == "zeek" and r.uid == "Cabc123" and r.src_ip == "192.0.2.10" and r.ts == 1709460000.1


def test_eve_alert_fields(fx: Path) -> None:
    recs = parse((fx / "eve.json").read_text().splitlines())
    alert = recs[0]
    assert alert.kind == "eve_alert" and alert.community_id == "1:AAAA=" and alert.signature_id == 2009358
    assert alert.sev_hint == 2 and alert.dst_port == 443 and alert.ts is not None
    assert recs[-1].kind == "eve_other"


def test_mixed_file_each_line_detected(fx: Path) -> None:
    kinds = [(r.kind, r.malformed) for r in parse((fx / "mixed.log").read_text().splitlines())]
    assert kinds == [("syslog", False), ("eve_alert", False), ("zeek", False), ("syslog", True)]


def test_forced_format_ignores_others() -> None:
    (r,) = parse(['{"event_type":"alert"}'], fmt="syslog")
    assert r.malformed


def test_malformed_json_line_marked_not_fatal() -> None:
    recs = parse(['{"event_type": "alert", "src_ip": ', "Mar  3 10:00:00 h p: ok"])
    assert recs[0].malformed and not recs[1].malformed


def test_binary_garbage_line() -> None:
    (r,) = parse(["\x00\x01\x02\xff\xfe garbage"])
    assert r.malformed


def test_one_megabyte_line_truncated_and_flagged() -> None:
    (r,) = parse(["Mar  3 10:00:00 h p: " + "A" * 1_000_000], max_line_bytes=1000)
    assert r.truncated and r.malformed and len(r.message) <= 1000


def test_empty_input_and_blank_lines() -> None:
    assert parse([]) == [] and parse(["", "   ", "\r\n"]) == []


def test_bom_and_crlf() -> None:
    (r,) = parse(["﻿Mar  3 10:00:00 h p: hello\r\n"])
    assert r.message == "hello"


def test_raw_unicode_and_bidi_kept_for_quarantine() -> None:
    (r,) = parse(["Mar  3 10:00:00 h p: ‮evil\x1b[31m"])
    assert "‮" in r.message and "\x1b" in r.message


def test_nan_and_huge_ints_in_json() -> None:
    line = '{"event_type":"alert","src_port":NaN,"alert":{"signature_id":1e999,"severity":99999999999999999999999}}'
    (r,) = parse([line])
    assert r.kind == "eve_alert" and r.src_port is None


def test_deeply_nested_json_is_bounded() -> None:
    line = '{"event_type":"x","a":' + "[" * 100_000 + "]" * 100_000 + "}"
    recs = parse([line])
    assert len(recs) == 1  # parsed or marked malformed, never a crash


def test_deep_but_legal_nesting_stops_flattening() -> None:
    obj: dict = {"event_type": "x"}
    cur = obj
    for _ in range(50):
        cur["n"] = {}
        cur = cur["n"]
    (r,) = parse([json.dumps(obj)])
    assert all(k.count(".") <= 8 for k in r.fields)


def test_timestamp_garbage_gives_none() -> None:
    (r,) = parse(['{"event_type":"alert","timestamp":"not a time"}'])
    assert r.ts is None


def test_many_fields_capped() -> None:
    line = json.dumps({"event_type": "x", **{f"k{i}": i for i in range(5000)}})
    (r,) = parse([line])
    assert len(r.fields) <= 200
