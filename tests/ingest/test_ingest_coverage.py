"""What an ingest run says it analysed: coverage over generated cloud logs, S3 (moto) and local.

The logs are generated at test time by ``log_factory`` in each cloud's own key layout and record
format, so detection, parsing, the time window and the coverage numbers are checked the way a
real bucket would exercise them.
"""

from __future__ import annotations

import gzip
import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3  # type: ignore[import-untyped]
import duckdb
import log_factory as lf
import pytest
from moto import mock_aws
from moto.core import DEFAULT_ACCOUNT_ID
from moto.s3.models import s3_backends

from gva.core.evidence import Coverage
from gva.core.run import EventBus, RunContext
from gva.core.tool import RawObservation
from gva.ingest.coverage import human_bytes
from gva.ingest.parsers import ParserSpec, RecordParser
from gva.ingest.planner import KeyPlanner
from gva.ingest.reader import parquet_text
from gva.ingest.sources import SKIP_KEY_DATE, SKIP_OLDER
from gva.ingest.tool import IngestInput, IngestObservation, IngestTool
from gva.scope import Scope, ScopeGuard
from gva.settings import LLMMode, Settings

BUCKET = "flow-log-bucket"
SECRET_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


def make_ctx(settings: Settings, run_id: str = "cov") -> RunContext:
    return RunContext(
        run_id=run_id,
        settings=settings,
        guard=ScopeGuard(Scope.passive_only()),
        llm_mode=LLMMode.OFF,
        providers=[],
        events=EventBus(),
        interactive=False,
    )


async def ingest(settings: Settings, run_id: str = "cov", **inputs: Any) -> tuple[IngestObservation, Coverage, Any]:
    tool = IngestTool()
    raw: RawObservation = await tool.collect(IngestInput(**inputs), make_ctx(settings, run_id))
    report = tool.analyse(raw)
    return IngestObservation.model_validate(raw.data), report.coverage, report


def values(coverage: Coverage) -> dict[str, str]:
    return {item.label: item.value for item in coverage.items}


# -- S3 (moto) ---------------------------------------------------------------------------------


@pytest.fixture
def s3(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Any]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(home / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(home / "credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAFAKEFAKEFAKEFAKE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fakesecretfakesecretfakesecretfakesecret")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        yield client


def put(s3: Any, key: str, body: bytes, modified: datetime) -> None:
    """Upload, then give the object the LastModified S3 would have given it on delivery."""
    s3.put_object(Bucket=BUCKET, Key=key, Body=body)
    s3_backends[DEFAULT_ACCOUNT_ID]["aws"].buckets[BUCKET].keys[key].last_modified = modified.replace(tzinfo=None)


def hourly_flow_logs(s3: Any, hours: int, now: datetime, prefix: str = "") -> list[tuple[str, datetime]]:
    """One gzipped v2 flow log per hour going back ``hours``, delivered at the time in its name."""
    written = []
    for back in range(hours):
        moment = now - timedelta(hours=back)
        key = lf.vpc_key(moment, prefix=prefix)
        put(s3, key, lf.vpc_flow_v2(moment, flows=5), moment)
        written.append((key, moment))
    return written


async def test_owner_case_dry_run_over_s3_vpc_flow_logs(s3: Any, settings: Settings) -> None:
    """``gva ingest s3://bucket/ --since 24h --max-objects 10 --dry-run`` on ordinary traffic."""
    now = lf.now_utc()
    written = hourly_flow_logs(s3, 72, now)
    since = now - timedelta(hours=24)
    fresh = [key for key, moment in written if moment > since]
    obs, coverage, report = await ingest(
        settings, uri=f"s3://{BUCKET}/", since="24h", dry_run=True, limits={"max_objects": 10}
    )
    # The 72 objects span three or four days: at least the oldest day folder is never listed,
    # objects in the listed folders but delivered before the window are passed over by
    # LastModified, and the read limit leaves the rest of the fresh objects unread.
    assert obs.folders_pruned >= 1
    assert obs.objects_read == 10 and obs.objects_read + obs.objects_unread == len(fresh)
    assert obs.objects_skipped.get(SKIP_OLDER, 0) == obs.objects_listed - len(fresh)
    assert set(obs.formats) == {"vpc_flow"} and obs.formats["vpc_flow"].objects == 10
    assert obs.records == 60 and obs.parse_errors == 0  # 5 flows + 1 NODATA line per object
    # Detectors really ran in the dry run, and nothing they could read was in these records.
    names = ["error bursts", "logging gaps", "rules: gva", "first seen"]
    assert [run.name for run in obs.detectors] == names
    # The API rules have nothing to read in flow records; the network triage rules read them all.
    api = {"error bursts", "logging gaps", "first seen"}
    assert all(run.hits == 0 and run.records == 0 for run in obs.detectors if run.name in api)
    assert next(run for run in obs.detectors if run.name == "rules: gva").records >= 60
    assert report.findings == []

    v = values(coverage)
    assert v["source"] == f"s3://{BUCKET}/" and v["read as"].startswith("arn:aws:sts::")
    assert v["S3 objects read"] == f"10 of {obs.objects_listed}"
    assert f"not read: over the max-objects limit (10): {len(fresh) - 10}" in v["S3 objects not read"]
    assert v["formats"] == "vpc_flow (10 S3 objects, 60 records)"
    assert v["records stored"].startswith("0 (dry run")
    assert "not covered by any detector" not in v  # the network triage rules read flow records
    assert v["event time range"].endswith("UTC")
    assert coverage.stored is False and coverage.empty_reason is None
    assert coverage.summary.startswith(f"Read 10 of {obs.objects_listed} S3 objects (")
    assert "vpc_flow records from" in coverage.summary and "4 detectors ran, 0 hits" in coverage.summary
    assert "none reads" not in coverage.summary and coverage.summary.endswith("dry run, nothing stored")
    assert len(coverage.sample) == 2 and all(line.startswith("vpc_flow: 2 ") for line in coverage.sample)


async def test_s3_nested_prefix_without_trailing_slash_is_listed(s3: Any, settings: Settings) -> None:
    now = lf.now_utc()
    hourly_flow_logs(s3, 3, now, prefix="exports/prod/")
    hourly_flow_logs(s3, 2, now, prefix="exports/test/")
    obs, coverage, _ = await ingest(settings, uri=f"s3://{BUCKET}/exports/prod", since="24h")
    assert obs.objects_listed == 3 and obs.objects_read == 3
    assert obs.formats["vpc_flow"].records == 18 and coverage.stored


async def test_s3_nothing_newer_than_since_says_so(s3: Any, settings: Settings) -> None:
    now = lf.now_utc()
    written = hourly_flow_logs(s3, 3, now - timedelta(hours=30))
    # Date folders older than the window's first day are never listed, so how many objects get
    # listed depends on the hour this runs at; count the ones that sit in a listed folder.
    listed = sum(1 for _key, moment in written if moment.date() >= (now - timedelta(hours=24)).date())
    obs, coverage, report = await ingest(settings, uri=f"s3://{BUCKET}/AWSLogs/", since="24h", dry_run=True)
    assert obs.objects_read == 0 and report.findings == []
    assert coverage.empty_reason is not None
    assert coverage.empty_reason.startswith("no S3 objects newer than ")
    assert obs.objects_listed == listed
    assert coverage.empty_reason.endswith(
        f"UTC under s3://{BUCKET}/AWSLogs/ ({listed} S3 objects listed, all outside it)"
    )
    assert coverage.summary.startswith("Nothing analysed: no S3 objects")


async def test_s3_cloudtrail_full_run_finds_and_reports(s3: Any, settings: Settings) -> None:
    now = lf.now_utc()
    put(s3, lf.cloudtrail_key(now), lf.cloudtrail(now, events=4), now)
    obs, coverage, _ = await ingest(settings, uri=f"s3://{BUCKET}/", since="24h")
    assert obs.formats["cloudtrail"].records == 4 and obs.store_path
    v = values(coverage)
    assert v["records stored"] == "4" and coverage.stored
    assert v["detector: rules: gva"].startswith("0 hits; ") and "bundled with GVA" in v["detector: rules: gva"]
    assert "gva rules update" in v["rule sources"]
    assert "baseline created" in v["detector: first seen"]
    assert "not covered by any detector" not in v


# -- local folder ------------------------------------------------------------------------------


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """The folder to ingest (the test's GVA data dir is a sibling, ``tmp_path / "gva-data"``)."""
    path = tmp_path / "logs"
    path.mkdir()
    return path


def write(root: Path, key: str, body: bytes, modified: datetime | None = None) -> Path:
    path = root / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    if modified is not None:
        os.utime(path, (modified.timestamp(), modified.timestamp()))
    return path


@pytest.mark.parametrize("dry_run", [False, True])
async def test_local_vpc_v2_and_v5_with_since(folder: Path, settings: Settings, dry_run: bool) -> None:
    now = lf.now_utc()
    old = now - timedelta(days=3)
    write(folder, lf.vpc_key(now), lf.vpc_flow_v2(now, flows=4), now)
    write(folder, lf.vpc_key(now).replace("9a8b7c6d", "5e5e5e5e"), lf.vpc_flow_v5(now, flows=3), now)
    write(folder, lf.vpc_key(old), lf.vpc_flow_v2(old), old)  # its day folder is outside the window
    obs, coverage, _ = await ingest(settings, uri=str(folder), since="24h", dry_run=dry_run)
    assert obs.objects_read == 2 and obs.formats["vpc_flow"].objects == 2
    assert obs.records == 5 + 3 and obs.records_outside_window == 0
    assert obs.folders_pruned == 0  # local folders are filtered by modification time, not planned
    assert obs.objects_skipped == {SKIP_OLDER: 1}
    v = values(coverage)
    assert v["files not read"] == f"{SKIP_OLDER}: 1"
    # v5 carries a region, so the first-seen check has records to look at.
    first = next(run for run in obs.detectors if run.name == "first seen")
    assert first.records == 3
    assert coverage.stored is (not dry_run)


async def test_local_key_stamp_filters_old_deliveries(folder: Path, settings: Settings) -> None:
    """A copied folder has fresh modification times; the delivery time in the name still counts."""
    now = lf.now_utc()
    old = now - timedelta(hours=30)
    write(folder, f"flows/{lf.vpc_key(old).rsplit('/', 1)[1]}", lf.vpc_flow_v2(old))
    write(folder, f"flows/{lf.vpc_key(now).rsplit('/', 1)[1]}", lf.vpc_flow_v2(now, flows=2))
    obs, coverage, _ = await ingest(settings, uri=str(folder), since="24h")
    assert obs.objects_read == 1 and obs.objects_skipped == {SKIP_KEY_DATE: 1}
    assert values(coverage)["files not read"] == f"{SKIP_KEY_DATE}: 1"
    assert obs.formats["vpc_flow"].records == 3


async def test_records_outside_window_reported(folder: Path, settings: Settings) -> None:
    old = lf.now_utc() - timedelta(days=5)
    write(folder, "flows/flow.log", gzip.decompress(lf.vpc_flow_v2(old, flows=3)))
    obs, coverage, _ = await ingest(settings, uri=str(folder), since="24h")
    assert obs.records == 4 and obs.records_outside_window == 4
    assert coverage.empty_reason == "4 records parsed, all outside the time window"
    assert values(coverage)["records dropped or unmapped"] == "outside the time window: 4"


async def test_unknown_format_only(folder: Path, settings: Settings) -> None:
    write(folder, "app/one.txt", b"hello there\nnothing to see\n")
    write(folder, "app/two.txt", b"")
    obs, coverage, _ = await ingest(settings, uri=str(folder), dry_run=True)
    assert obs.formats["unknown"].objects == 2
    v = values(coverage)
    assert v["files with problems"] == "empty: 1"
    assert "unknown" in v["automap"] and "stored as raw lines" in v["automap"]
    assert coverage.sample == ["unknown: hello there", "unknown: nothing to see"]


async def test_own_data_folder_is_never_read(tmp_path: Path, settings: Settings) -> None:
    """Ingesting a folder that holds GVA's data dir must not read its own event stores back."""
    write(tmp_path, "flows/flow.log", gzip.decompress(lf.vpc_flow_v2(lf.now_utc(), flows=1)))
    first, _, _ = await ingest(settings, uri=str(tmp_path), run_id="one")
    second, coverage, _ = await ingest(settings, uri=str(tmp_path), run_id="two")
    for obs in (first, second):
        assert set(obs.formats) == {"vpc_flow"} and obs.objects_read == 1
    assert second.objects_skipped == {"GVA's own data folder (its event stores)": 1}
    assert values(coverage)["files listed"] == "1 file"


async def test_empty_folder(folder: Path, settings: Settings) -> None:
    obs, coverage, _ = await ingest(settings, uri=str(folder), dry_run=True)
    assert obs.objects_listed == 0
    assert coverage.empty_reason == f"no files under local folder {folder}"


async def test_samples_are_masked_and_short(folder: Path, settings: Settings) -> None:
    now = lf.now_utc()
    trail = json.loads(gzip.decompress(lf.cloudtrail(now, events=1)))
    trail["Records"][0]["userIdentity"]["accessKeyId"] = SECRET_KEY_ID
    trail["Records"][0]["requestParameters"] = {"note": "x" * 2000}
    write(folder, lf.cloudtrail_key(now), gzip.compress(json.dumps(trail).encode()))
    _, coverage, _ = await ingest(settings, uri=str(folder), dry_run=True)
    assert len(coverage.sample) == 1 and SECRET_KEY_ID not in coverage.sample[0]
    assert "REDACTED" in coverage.sample[0] and len(coverage.sample[0]) <= 220


async def test_unread_counting_stops_at_its_cap(folder: Path, settings: Settings) -> None:
    for n in range(6):
        write(folder, f"flows/{n}.log", gzip.decompress(lf.vpc_flow_v2(lf.now_utc(), flows=1)))
    obs, coverage, _ = await ingest(settings, uri=str(folder), limits={"max_objects": 2}, count_unread=2)
    assert obs.objects_read == 2 and obs.objects_unread == 2 and not obs.unread_counted_all
    v = values(coverage)
    assert v["files read"] == "2 of 4+" and "there may be more" in v["files listed"]


# -- every other cloud format ------------------------------------------------------------------


def _formats(now: datetime) -> list[tuple[str, str, bytes, int]]:
    """(expected format, key, body, records) for each cloud log the ingest should recognise."""
    gcloud_array = json.dumps([json.loads(line) for line in lf.gcp_audit(now).decode().splitlines()], indent=2)
    return [
        ("cloudtrail", lf.cloudtrail_key(now), lf.cloudtrail(now, events=3), 3),
        ("s3_access", lf.s3_access_key(now), lf.s3_access(now, lines=3), 3),
        ("alb", lf.alb_key(now), lf.alb(now, lines=3), 3),
        ("azure_activity", lf.azure_activity_key(now), lf.azure_activity(now, events=3), 3),
        ("azure_nsg_flow", lf.nsg_flow_key(now), lf.nsg_flow_v2(now, tuples=4), 4),
        ("gcp_audit", lf.gcp_key("cloudaudit.googleapis.com/activity", now), lf.gcp_audit(now, events=3), 3),
        ("gcp_vpc_flow", lf.gcp_key("compute.googleapis.com/vpc_flows", now), lf.gcp_vpc_flow(now, flows=3), 3),
        ("gcp_audit", "exports/gcloud-logging-read.json", gcloud_array.encode(), 3),
    ]


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("case", range(8))
async def test_each_cloud_format_is_detected_with_coverage(
    folder: Path, settings: Settings, case: int, dry_run: bool
) -> None:
    now = lf.now_utc() - timedelta(minutes=10)
    fmt, key, body, records = _formats(now)[case]
    write(folder, key, body, now)
    obs, coverage, _ = await ingest(settings, uri=str(folder), since="24h", dry_run=dry_run, run_id=f"f{case}")
    assert set(obs.formats) == {fmt}, obs.warnings
    assert obs.records == records and obs.records_mapped == records and obs.parse_errors == 0
    assert obs.first_event is not None and obs.last_event is not None
    assert now - timedelta(hours=1) <= obs.first_event <= obs.last_event <= now + timedelta(minutes=1)
    v = values(coverage)
    assert v["formats"] == f"{fmt} (1 file, {records} {'record' if records == 1 else 'records'})"
    assert v["records parsed"] == str(records) and coverage.sample
    assert all(line.startswith(f"{fmt}: ") for line in coverage.sample)
    # error bursts, logging gaps, one line per rule source and the first-seen check
    assert coverage.stored is (not dry_run) and len(obs.detectors) == 3 + len(obs.rule_sources)
    assert obs.rule_sources


async def test_preview_dry_run_coverage(folder: Path, settings: Settings) -> None:
    now = lf.now_utc()
    write(folder, lf.vpc_key(now), lf.vpc_flow_v2(now))
    obs, coverage, _ = await ingest(settings, uri=str(folder), dry_run=True, dry_run_detect=False)
    assert obs.preview and obs.records == 0 and obs.detectors == []
    v = values(coverage)
    assert v["formats"] == "vpc_flow (1 file)" and v["records"].startswith("not parsed")
    assert coverage.sample and coverage.sample[0].startswith("vpc_flow: 2 ")  # the header line is no sample
    assert "format-only dry run" in coverage.summary


# -- Parquet -----------------------------------------------------------------------------------


def flow_parquet(tmp_path: Path, start: int, rows: int = 4) -> bytes:
    """A VPC Flow Logs Parquet file (columns as AWS names them) with ``rows`` flows from ``start``."""
    path = tmp_path / "flows.parquet"
    select = (
        "SELECT 5::INT AS version, '111122223333' AS account_id, 'eni-0a1b2c3d4e5f60718' AS interface_id, "  # noqa: S608
        "'10.0.0.' || i AS srcaddr, '198.51.100.1' AS dstaddr, (40000 + i)::INT AS srcport, 443 AS dstport, "
        "6 AS protocol, 3::BIGINT AS packets, 300::BIGINT AS bytes, "
        f"({start} + i)::BIGINT AS start, ({start} + 60 + i)::BIGINT AS \"end\", 'ACCEPT' AS action, "
        f"'OK' AS log_status, NULL::VARCHAR AS pkt_src_aws_service FROM range({int(rows)}) t(i)"
    )
    duckdb.sql(f"COPY ({select}) TO '{path}' (FORMAT PARQUET)")
    return path.read_bytes()


async def test_vpc_flow_parquet_is_read(tmp_path: Path, settings: Settings) -> None:
    now = lf.now_utc()
    body = flow_parquet(tmp_path, int(now.timestamp()) - 300)
    logs = tmp_path / "logs"
    key = (
        "AWSLogs/aws-account-id=111122223333/aws-service=vpcflowlogs/aws-region=ap-south-1/"
        f"year={now:%Y}/month={now:%m}/day={now:%d}/hour={now:%H}/"
        f"111122223333_vpcflowlogs_ap-south-1_fl-0123456789abcdef0_{now:%Y%m%dT%H%M}Z_9a8b7c6d.log.parquet"
    )
    write(logs, key, body, now)
    obs, coverage, _ = await ingest(settings, uri=str(logs), since="24h", dry_run=True)
    assert obs.formats["vpc_flow"].objects == 1 and obs.records == 4 and obs.records_mapped == 4
    assert coverage.sample[0].startswith("vpc_flow: 5 111122223333 eni-")


def test_parquet_text_other_columns_become_json_lines(tmp_path: Path) -> None:
    path = tmp_path / "other.parquet"
    duckdb.sql(f"COPY (SELECT 'a' AS name, 1 AS n UNION ALL SELECT 'b', 2) TO '{path}' (FORMAT PARQUET)")
    text, cut = parquet_text(path.read_bytes(), 10_000)
    assert not cut and [json.loads(line) for line in text.splitlines()] == [
        {"name": "a", "n": 1},
        {"name": "b", "n": 2},
    ]
    text, cut = parquet_text(flow_parquet(tmp_path, 1_766_000_000, rows=50), 200)
    assert cut and len(text.encode()) <= 200 and text.startswith("version account-id interface-id srcaddr")


async def test_broken_parquet_is_a_problem_not_a_crash(folder: Path, settings: Settings) -> None:
    write(folder, "flows/x.parquet", b"PAR1" + b"\x00" * 64)
    obs, coverage, _ = await ingest(settings, uri=str(folder))
    assert obs.object_problems == {"parquet object not readable": 1}
    assert values(coverage)["files with problems"] == "parquet object not readable: 1"


# -- planner, parser and helpers ---------------------------------------------------------------


async def test_planner_reads_hive_partitions() -> None:
    tree = {
        "": ["AWSLogs/"],
        "AWSLogs/": ["AWSLogs/aws-account-id=1/"],
        "AWSLogs/aws-account-id=1/": ["AWSLogs/aws-account-id=1/year=2026/"],
        "AWSLogs/aws-account-id=1/year=2026/": ["AWSLogs/aws-account-id=1/year=2026/month=12/"],
        "AWSLogs/aws-account-id=1/year=2026/month=12/": [
            f"AWSLogs/aws-account-id=1/year=2026/month=12/day={d:02d}/" for d in (16, 17, 18)
        ],
    }

    async def children(prefix: str) -> list[str]:
        return tree.get(prefix, [])

    planner = KeyPlanner()
    since = datetime(2026, 12, 17, 9, tzinfo=UTC)
    planned = await planner.plan("", since, None, children)
    assert planned == [f"AWSLogs/aws-account-id=1/year=2026/month=12/day={d}/" for d in (17, 18)]
    assert planner.pruned == 1
    key = "AWSLogs/aws-account-id=1/year=2026/month=12/day=18/hour=07/x.parquet"
    assert KeyPlanner.key_time(key) == datetime(2026, 12, 18, 7, tzinfo=UTC)


def test_key_stamp() -> None:
    assert KeyPlanner.key_stamp(lf.vpc_key(datetime(2026, 12, 18, 8, 5, tzinfo=UTC))) == datetime(
        2026, 12, 18, 8, 5, tzinfo=UTC
    )
    assert KeyPlanner.key_stamp("s3-access/2026-12-18-08-05-12-0A1B2C3D4E5F6A7B") == datetime(
        2026, 12, 18, 8, 5, tzinfo=UTC
    )
    assert KeyPlanner.key_stamp("plain/file.log") is None
    since = datetime(2026, 12, 18, 9, 30, tzinfo=UTC)
    # Delivered within the slack of the window: kept; delivered well before it: passed over.
    assert KeyPlanner.key_in_window(lf.vpc_key(datetime(2026, 12, 18, 8, 45, tzinfo=UTC)), since, None)
    assert not KeyPlanner.key_in_window(lf.vpc_key(datetime(2026, 12, 18, 8, 15, tzinfo=UTC)), since, None)


def test_json_lines_parser_reads_an_array_export_and_survives_a_cut() -> None:
    parser = RecordParser.for_spec(ParserSpec(kind="json_lines"))
    text = '\ufeff  [\n {"a": 1},\n {"a": 2},\n 3,\n {"a": 4}\n]\n'
    assert [r.fields["a"] for r in parser.parse(text)] == [1, 2, 4] and parser.errors == 1
    cut = RecordParser.for_spec(ParserSpec(kind="json_lines"))
    assert [r.fields["a"] for r in cut.parse('[{"a": 1}, {"a": 2}, {"a"')] == [1, 2] and cut.errors == 1


def test_human_bytes() -> None:
    assert [human_bytes(n) for n in (0, 999, 1000, 12_345_678, 3 * 10**12, 5 * 10**15)] == [
        "0 B",
        "999 B",
        "1.0 KB",
        "12.3 MB",
        "3.0 TB",
        "5000.0 TB",
    ]
