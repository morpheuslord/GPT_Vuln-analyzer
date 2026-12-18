"""Hostile log input: backtracking bait, secrets in every shape, bombs, odd files, forged fields."""

import gzip
import os
import time
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.tools.logs.checks import LogChecks
from gva.tools.logs.collector import LogCollector, LogRedactor, LogScan, LogsError
from gva.tools.logs.grouping import ActionGroup, ActionGrouper
from gva.tools.logs.inputs import LogsInput
from gva.tools.logs.parsers import ParserSelector
from gva.tools.logs.records import LogRecord
from gva.tools.logs.suppression import FalsePositiveList
from gva.tools.logs.tool import LogsTool
from tests.tools.logs.conftest import FakeQuarantine
from tests.tools.progress_recorder import null_ctx


def scan(path: Path, **kw: object) -> LogScan:
    return LogCollector(LogsInput(path=path, **kw), datetime.now(UTC)).run()  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "line",
    [
        "<1>1 a b c d e " + "[]" * 30_000 + "x",
        "<1>1 a b c d e [" + "\\]" * 30_000,
        "<1>Mar  3 10:00:00 " + "h" * 60_000 + " ",
        "Mar  3 10:00:00 h p[1]: " + "password=" * 6_000 + '"token": "' + "\\" * 5_000,
    ],
)
def test_backtracking_bait_lines_parse_and_redact_fast(line: str) -> None:
    start = time.monotonic()
    records = list(ParserSelector("auto", max_line_bytes=65_536).parse_stream([line], "t.log"))
    for record in records:
        LogRedactor().redact(record.message)
    assert time.monotonic() - start < 2


def test_rfc5424_escaped_bracket_in_structured_data() -> None:
    (r,) = ParserSelector("syslog").parse_stream(
        ['<34>1 2024-03-03T10:00:00Z h app 1 ID [a x="y\\]z"][b c="d"] msg'], "t"
    )
    assert r.message == "msg" and "[b" in str(r.fields["structured_data"])


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("login ok access_token=tok123 next", "tok123"),
        ('payload {"password": "hun ter2", "user": "bob"}', "hun ter2"),
        ("db_password='p@ss w0rd' host=x", "p@ss w0rd"),
        ("fetch https://bob:s3cr3t@repo.example/x failed", "s3cr3t"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.zzz", "eyJhbGciOiJIUzI1NiJ9"),
        ("Proxy-Authorization: Digest username=bob", "username=bob"),
        ("api-key: k-999-xyz", "k-999-xyz"),
        ("-----BEGIN RSA PRIVATE KEY----- MIIEow -----END RSA PRIVATE KEY-----", "MIIEow"),
    ],
)
def test_redactor_masks_common_secret_shapes(text: str, secret: str) -> None:
    out = LogRedactor().redact(text)
    assert secret not in out and "[REDACTED]" in out
    assert LogRedactor().redact(out) == out  # redacting twice changes nothing


def test_redactor_leaves_ordinary_auth_messages_alone() -> None:
    text = "Failed password for invalid user admin from 198.51.100.7 port 4000 ssh2"
    assert LogRedactor().redact(text) == text


def test_gzip_detected_by_content_not_name(tmp_path: Path) -> None:
    p = tmp_path / "messages.log"
    p.write_bytes(gzip.compress(b"Mar  3 10:00:00 h p[1]: hello\n"))
    result = scan(p)
    assert result.records == 1 and result.complete


def test_gzip_bomb_of_one_endless_line_stops_at_the_byte_cap(tmp_path: Path) -> None:
    p = tmp_path / "bomb.log.gz"
    p.write_bytes(gzip.compress(b"A" * 50_000_000))  # about 50 KB on disk
    start = time.monotonic()
    result = scan(p, max_bytes=1_000_000, max_line_bytes=1000)
    assert not result.complete and any("max_bytes" in w for w in result.warnings)
    assert time.monotonic() - start < 10


def test_corrupt_gzip_is_a_warning_not_a_crash(tmp_path: Path) -> None:
    body = gzip.compress(b"Mar  3 10:00:00 h p[1]: hello\n" * 2000)
    p = tmp_path / "bad.log.gz"
    p.write_bytes(body[:20] + bytes(b ^ 0x5A for b in body[20:200]) + body[200:])
    result = scan(p)
    assert not result.complete and any("ended early" in w for w in result.warnings)


def test_pipe_inside_a_folder_is_skipped_not_opened(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("Mar  3 10:00:00 h p[1]: hello\n")
    os.mkfifo(tmp_path / "pipe.log")
    result = scan(tmp_path)
    assert result.files == ["a.log"] and any("not a regular file" in w for w in result.warnings)


def test_pipe_given_directly_is_an_error(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.log")
    with pytest.raises(LogsError):
        scan(tmp_path / "pipe.log")


def test_forged_zero_severity_cannot_mask_a_real_alert() -> None:
    g = ActionGrouper(300)
    for sev in (0, -5, 1):
        g.add(
            LogRecord(
                line_no=1, source_file="e", kind="eve_alert", ts=1.0, community_id="1:A=", signature="S", sev_hint=sev
            ),
            None,
        )
    assert g.groups()[0].top_sev_hint == 1


def _alert_group(signatures: list[str]) -> ActionGroup:
    g = ActionGrouper(300)
    for i, sig in enumerate(signatures):
        g.add(LogRecord(line_no=i, source_file="e", kind="eve_alert", ts=1.0, community_id="1:A=", signature=sig), None)
    (group,) = g.groups()
    return group


def test_full_signature_list_cannot_be_suppressed_by_a_regex_rule(tmp_path: Path) -> None:
    rules = tmp_path / "fp.toml"
    rules.write_text('[[rule]]\nid="r"\n[rule.match]\nsignature_regex = "^ET POLICY"\n')
    fps = FalsePositiveList(rules)
    benign = [f"ET POLICY benign {i}" for i in range(ActionGrouper.MAX_LIST)]
    whole = _alert_group(benign)
    assert (
        not whole.partial_lists and fps.matches(whole, date(2026, 12, 17)) is not None
    )  # control: a full list matches
    cut = _alert_group([*benign, "ET EXPLOIT real"])  # the eleventh signature is not kept
    assert cut.partial_lists == ["signatures"] and fps.matches(cut, date(2026, 12, 17)) is None


@pytest.mark.parametrize("pattern", ["(a|ab)*c", "(x+)+", "(\\\\w{1,9}){20}"])
def test_branching_repeated_groups_are_refused(tmp_path: Path, pattern: str) -> None:
    rules = tmp_path / "fp.toml"
    rules.write_text(f'[[rule]]\nid="r"\n[rule.match]\nsignature_regex = "{pattern}"\n')
    with pytest.raises(ConfigError):
        FalsePositiveList(rules)


def test_unknown_match_key_is_refused(tmp_path: Path) -> None:
    rules = tmp_path / "fp.toml"
    rules.write_text('[[rule]]\nid="r"\n[rule.match]\nprogram = "cron"\nsignatur_id = 5\n')
    with pytest.raises(ConfigError):
        FalsePositiveList(rules)


def test_suppression_cannot_hide_a_high_failed_login_burst() -> None:
    # The bundled cron rule matches this group, but 150 failed logins is HIGH and must stay visible.
    group = ActionGroup(
        group_id="g1", key_kind="host", key="web01", count=150, programs=["cron"], categories={"auth_failure": 150}
    )
    scan_ = LogScan(as_of=date(2026, 12, 17), groups=[group.model_dump(mode="json")])
    facts, findings, warnings = LogChecks(scan_, FalsePositiveList()).run()
    assert [f.severity for f in findings if f.rule_id == "LOG-GRP-001"] == [Severity.HIGH]
    assert not [f for f in facts if f.kind == "logs.suppressed_group"]
    assert any("fp-cron-hourly" in w for w in warnings)


async def test_lookups_refuse_before_the_pack_is_built(fx: Path) -> None:
    tool = LogsTool()
    raw = await tool.collect(LogsInput(path=fx / "syslog3164.log"), null_ctx())  # type: ignore[arg-type]
    report = tool.analyse(raw)
    get_group, get_examples, _ = (t.function for t in tool.llm_tools(report, raw))
    assert get_group("g1").startswith("error")
    assert all(e.startswith("error") for e in get_examples(raw.data["scan"]["templates"][0]["template"]["template_id"]))


async def test_pack_subjects_carry_no_raw_keys(fx: Path) -> None:
    tool = LogsTool()
    raw = await tool.collect(LogsInput(path=fx / "eve.json"), null_ctx())  # type: ignore[arg-type]
    report = tool.analyse(raw)
    pack, _ = tool.evidence_pack(report, raw, FakeQuarantine())  # type: ignore[arg-type]
    assert {f.subject for f in pack.facts} == {"input"}


async def test_unreadable_suppression_file_is_config_error(tmp_path: Path, fx: Path) -> None:
    with pytest.raises(ConfigError):
        await LogsTool().collect(LogsInput(path=fx / "eve.json", suppression_file=tmp_path), null_ctx())  # type: ignore[arg-type]
