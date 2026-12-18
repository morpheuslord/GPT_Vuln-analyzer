"""The logs report says which files, lines, formats and time range were read, with redacted sample lines."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from gva.core.run import RunContext
from gva.tools.logs.inputs import LogsInput
from gva.tools.logs.tool import LogsTool
from tests.tools.progress_recorder import null_ctx

CTX: RunContext = null_ctx()  # type: ignore[assignment]

AUTH = [
    "Dec 18 08:00:01 web1 sshd[100]: Failed password for invalid user admin from 203.0.113.5 port 40000 ssh2",
    "Dec 18 08:00:02 web1 sshd[101]: Failed password for invalid user admin from 203.0.113.5 port 40001 ssh2",
    "Dec 18 08:05:00 web1 app[7]: login ok user=bob password=hunter2 token=abcd1234efgh",
]
EVE = {
    "timestamp": "2026-12-18T09:00:00.000000+0000", "event_type": "alert", "src_ip": "10.0.0.5", "src_port": 4444,
    "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP",
    "alert": {"signature": "ET SCAN test", "signature_id": 1, "severity": 2},
}  # fmt: skip


async def coverage(path: Path, **kw: object):  # type: ignore[no-untyped-def]
    tool = LogsTool()
    raw = await tool.collect(LogsInput(path=path, template_cache=path.parent / "cache.json", **kw), CTX)  # type: ignore[arg-type]
    return tool.analyse(raw).coverage


def items(cov) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in cov.items}


async def test_folder_of_mixed_formats(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "auth.log.gz").write_bytes(gzip.compress(("\n".join(AUTH) + "\n").encode()))
    (logs / "eve.json").write_text(json.dumps(EVE) + "\n", encoding="utf-8")
    cov = await coverage(logs, window_seconds=120)
    found = items(cov)
    assert found["files read"] == "2: auth.log.gz, eve.json"
    assert found["lines read"] == "4" and found["records parsed"] == "4"
    assert found["formats"] == "syslog (3), eve_alert (1)"
    assert found["parse failures"] == "0 malformed"
    assert found["time range"].endswith("09:00:00 UTC") and "08:00:01 to " in found["time range"]
    assert "action grouping (120 s window)" in found["detectors run"]
    assert "false-positive list" in found["detectors run"]
    assert "Read 4 lines" in cov.summary and "2 files" in cov.summary
    assert cov.empty_reason is None
    # One sample per kind of record, redacted, never the secret.
    assert len(cov.sample) == 3
    assert any(line.startswith("eve.json:1 eve_alert TCP 10.0.0.5:4444 -> 10.0.0.9:80") for line in cov.sample)
    blob = cov.model_dump_json()
    assert "hunter2" not in blob and "abcd1234efgh" not in blob


async def test_unsupported_format_is_named_not_called_syslog(tmp_path: Path) -> None:
    access = tmp_path / "access.log"
    access.write_text(
        '203.0.113.9 - - [18/Dec/2026:08:00:00 +0000] "GET /?password=s3cret HTTP/1.1" 404 153 "-" "curl"\n',
        encoding="utf-8",
    )
    cov = await coverage(access)
    assert items(cov)["formats"] == "unrecognised format (1)"
    assert "No line matched a supported format" in cov.summary
    assert "s3cret" not in cov.model_dump_json()


async def test_empty_file_says_so(tmp_path: Path) -> None:
    empty = tmp_path / "empty.log"
    empty.write_text("\n\n", encoding="utf-8")
    cov = await coverage(empty)
    assert cov.empty_reason == "the files held no log lines"
    assert items(cov)["time range"] == "no timestamps found"
