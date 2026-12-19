"""The rules log: one JSON line per step, size rotation, filtered reads and the printer on screen."""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

import pytest

from gva.rules.audit import RulesLog
from gva.settings import Settings


def read_lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def test_event_writes_one_json_line_with_its_data(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    log.event("fetch", "downloaded sigmahq", source="sigmahq", bytes=1234, tags=["a", "b"])
    (entry,) = read_lines(tmp_path / "rules.log")
    assert entry["kind"] == "fetch" and entry["level"] == "info"
    assert entry["message"] == "downloaded sigmahq"
    assert entry["source"] == "sigmahq" and entry["bytes"] == 1234 and entry["tags"] == ["a", "b"]
    assert str(entry["time"]).endswith("+00:00")  # UTC, timezone aware


def test_event_creates_missing_folders(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "a" / "b" / "rules.log")
    log.event("install", "installed")
    assert (tmp_path / "a" / "b" / "rules.log").is_file()


def test_unknown_level_is_recorded_as_info(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    log.event("run", "odd", level="catastrophic")
    assert read_lines(tmp_path / "rules.log")[0]["level"] == "info"


def test_long_message_is_cut_to_2000_characters(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    log.event("run", "m" * 5000)
    assert len(read_lines(tmp_path / "rules.log")[0]["message"]) == 2000


def test_data_is_made_plain_and_bounded(tmp_path: Path) -> None:
    class Opaque:
        def __str__(self) -> str:
            return "opaque-object"

    log = RulesLog(tmp_path / "rules.log")
    log.event(
        "run",
        "shapes",
        obj=Opaque(),
        path=tmp_path,
        nested={1: {"deep": Opaque()}},
        many=list(range(500)),
        big_dict={f"k{i}": i for i in range(300)},
        missing=None,
        ratio=0.5,
    )
    entry = read_lines(tmp_path / "rules.log")[0]
    assert entry["obj"] == "opaque-object"
    assert entry["path"] == str(tmp_path)
    assert entry["nested"] == {"1": {"deep": "opaque-object"}}
    assert len(entry["many"]) == 200
    assert len(entry["big_dict"]) == 200
    assert entry["missing"] is None and entry["ratio"] == 0.5


def test_hostile_text_stays_on_one_line(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    log.event("run", 'line one\nline two\r\n"quoted" ‮ reversed', note="tab\tand\nnewline")
    lines = (tmp_path / "rules.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert read_lines(tmp_path / "rules.log")[0]["note"] == "tab\tand\nnewline"


def test_rotation_keeps_the_configured_number_of_backups(tmp_path: Path) -> None:
    path = tmp_path / "rules.log"
    log = RulesLog(path, max_bytes=1024, backups=2)
    for index in range(200):
        log.event("run", f"event {index}", pad="x" * 60)
    assert path.is_file()
    assert (tmp_path / "rules.log.1").is_file() and (tmp_path / "rules.log.2").is_file()
    assert not (tmp_path / "rules.log.3").exists()
    assert path.stat().st_size <= 1024
    # The newest event is always in the live file, and older ones are never reordered.
    assert read_lines(path)[-1]["message"] == "event 199"


def test_rotation_with_no_backups_drops_the_old_file(tmp_path: Path) -> None:
    path = tmp_path / "rules.log"
    log = RulesLog(path, max_bytes=1024, backups=0)
    for index in range(100):
        log.event("run", f"event {index}", pad="x" * 60)
    assert not (tmp_path / "rules.log.1").exists()
    assert path.stat().st_size <= 1024


def test_tiny_max_bytes_is_raised_to_a_floor(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log", max_bytes=1, backups=-4)
    assert log.max_bytes == 1024 and log.backups == 0


def test_tail_filters_by_kind_source_and_level(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    log.event("fetch", "a", source="sigmahq")
    log.event("fetch", "b", level="warning", source="wazuh")
    log.event("run", "c", source="sigmahq")
    assert [e["message"] for e in log.tail(kind="fetch")] == ["a", "b"]
    assert [e["message"] for e in log.tail(source="sigmahq")] == ["a", "c"]
    assert [e["message"] for e in log.tail(level="warning")] == ["b"]
    assert [e["message"] for e in log.tail(kind="run", source="wazuh")] == []


def test_tail_returns_the_last_n_oldest_first(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    for index in range(10):
        log.event("run", f"e{index}")
    assert [e["message"] for e in log.tail(3)] == ["e7", "e8", "e9"]
    assert len(log.tail(500)) == 10
    assert log.tail(0) == []


def test_tail_reads_across_rotated_files_and_skips_bad_lines(tmp_path: Path) -> None:
    path = tmp_path / "rules.log"
    log = RulesLog(path, max_bytes=1024, backups=3)
    for index in range(60):
        log.event("run", f"e{index}", pad="x" * 60)
    with path.open("a", encoding="utf-8") as handle:
        handle.write("not json at all\n[1, 2, 3]\n\n")
    messages = [e["message"] for e in log.tail(500)]
    assert messages[-1] == "e59"
    assert len(messages) == len(set(messages))  # nothing read twice across files


def test_tail_of_a_missing_log_is_empty(tmp_path: Path) -> None:
    assert RulesLog(tmp_path / "nothing" / "rules.log").tail() == []


def test_tail_with_negative_count_returns_nothing(tmp_path: Path) -> None:
    log = RulesLog(tmp_path / "rules.log")
    log.event("run", "only")
    assert log.tail(-1) == []


def test_printer_gets_messages_and_debug_only_when_verbose(tmp_path: Path) -> None:
    shown: list[str] = []
    log = RulesLog(tmp_path / "rules.log")
    log.attach(shown.append)
    log.event("run", "plain")
    log.event("run", "bad", level="warning")
    log.event("run", "hidden", level="debug")
    assert shown == ["plain", "warning: bad"]

    shown.clear()
    log.attach(shown.append, verbose=True)
    log.event("run", "shown now", level="debug")
    assert shown == ["debug: shown now"]
    assert len(read_lines(tmp_path / "rules.log")) == 4  # the file always gets everything


def test_events_are_also_sent_to_the_python_logger(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="gva.rules.fetch")
    RulesLog(tmp_path / "rules.log").event("fetch", "fetched it")
    assert any(r.name == "gva.rules.fetch" and r.getMessage() == "fetched it" for r in caplog.records)


def test_unwritable_log_never_breaks_the_run(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, not a folder", encoding="utf-8")
    shown: list[str] = []
    log = RulesLog(blocker / "rules.log")
    log.attach(shown.append)
    log.event("run", "still shown")  # must not raise
    assert shown == ["still shown"]
    assert log.tail() == []


def test_concurrent_writers_never_interleave_lines(tmp_path: Path) -> None:
    path = tmp_path / "rules.log"
    log = RulesLog(path, max_bytes=10_000_000)

    def write(worker: int) -> None:
        for index in range(100):
            log.event("run", f"w{worker}-{index}", payload="y" * 200)

    threads = [threading.Thread(target=write, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(read_lines(path)) == 400


def test_default_log_lives_under_the_rules_data_folder() -> None:
    settings = Settings()
    assert RulesLog.default(settings).path == settings.rules.dir(settings) / "rules.log"


def test_detail_writes_nothing_unless_verbose(tmp_path: Path) -> None:
    quiet = RulesLog(tmp_path / "quiet.log")
    quiet.detail("skip", "rule a: cannot run", rule="a")
    assert not (tmp_path / "quiet.log").exists()
    loud = RulesLog(tmp_path / "loud.log")
    loud.attach(lambda text: None, verbose=True)
    loud.detail("skip", "rule a: cannot run", rule="a")
    (entry,) = read_lines(tmp_path / "loud.log")
    assert entry["kind"] == "skip" and entry["level"] == "debug" and entry["rule"] == "a"
