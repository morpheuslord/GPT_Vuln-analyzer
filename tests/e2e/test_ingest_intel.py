"""``gva ingest`` on a local folder of generated cloud logs, and the offline ``gva intel`` commands."""

from __future__ import annotations

import shutil
import ssl
import threading
from collections.abc import Iterator
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from tests.e2e import datagen
from tests.e2e.conftest import Gva, check_json_report, titles
from tests.e2e.targets import LOOPBACK, make_self_signed

REPO = Path(__file__).resolve().parents[2]
INGEST = ("--llm-mode", "off", "--progress", "plain", "--no-color", "--no-automap")


@pytest.fixture
def cloud(tmp_path: Path) -> Path:
    return datagen.cloud_logs(tmp_path / "cloud-logs")


def test_ingest_dry_run_reads_everything_and_stores_nothing(gva: Gva, cloud: Path) -> None:
    out = gva.root / "dry"
    result = gva("ingest", str(cloud), "--dry-run", *INGEST, "-o", "json", "--out-dir", str(out)).assert_clean()
    files = len(datagen.CLOUD_LOGS)
    assert f"{files} of {files} listed objects read" in result.stderr
    assert "dry run: nothing stored" in result.stderr
    report = check_json_report(result.report(out, ".json"), "ingest")
    # A dry run parses and runs the detectors, but keeps nothing.
    assert report["findings"]
    assert [entry["stored"] for entry in report["coverage"]] == [False]


def test_ingest_parses_every_cloud_format_and_detects(gva: Gva, cloud: Path) -> None:
    out = gva.root / "real"
    result = gva("ingest", str(cloud), *INGEST, "-o", "json", "-o", "sarif", "--out-dir", str(out)).assert_clean()
    assert "0 parse errors" in result.stderr
    report = check_json_report(result.report(out, ".json"), "ingest")
    found = " | ".join(titles(report))
    # One detection from each cloud: the stopped trail, the deleted Azure diagnostic setting, the GCP sink.
    assert "CloudTrail" in found
    assert "Azure" in found
    assert "GCP" in found
    assert "AKIAE2EFAKEFAKEFAKE0" not in result.report(out, ".json").read_text(encoding="utf-8")


def test_ingest_since_window_and_limits(gva: Gva, cloud: Path) -> None:
    result = gva("ingest", str(cloud), "--since", "24h", "--max-objects", "3", "--dry-run", *INGEST).assert_clean()
    assert "3 of" in result.stderr


def test_ingest_missing_folder_is_a_usage_error(gva: Gva, tmp_path: Path) -> None:
    gva("ingest", str(tmp_path / "nope"), *INGEST).assert_clean(2)


def test_ingest_print_policy_for_each_cloud(gva: Gva) -> None:
    for cloud in ("aws", "gcp", "azure"):
        result = gva("ingest", "--print-policy", cloud).assert_clean()
        assert result.stdout.strip()


@pytest.fixture
def intel_mirror(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    """The KEV fixture served over HTTPS on loopback with a throwaway certificate."""
    root = tmp_path / "mirror"
    root.mkdir()
    shutil.copy(REPO / "tests" / "fixtures" / "intel" / "kev.json", root / "kev.json")
    cert, key = make_self_signed(tmp_path)
    server = ThreadingHTTPServer((LOOPBACK, 0), partial(_QuietHandler, directory=str(root)))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://{LOOPBACK}:{server.server_address[1]}/kev.json", cert
    finally:
        server.shutdown()
        server.server_close()


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def test_intel_status_update_from_local_mirror_then_score(gva: Gva, intel_mirror: tuple[str, Path]) -> None:
    url, cert = intel_mirror
    before = gva("intel", "status").assert_clean()
    assert "MISSING" in before.stdout
    tls_env = {"SSL_CERT_FILE": str(cert)}
    update = gva("intel", "update", "-s", "kev", "--url", f"kev={url}", "--progress", "plain", env=tls_env)
    update.assert_clean()
    assert "kev: ok" in update.stdout
    status = gva("intel", "status").assert_clean()
    assert any(line.startswith("kev") and "ok" in line for line in status.stdout.splitlines())
    out = gva.root / "score"
    scored = gva("scan", "score", "--cve", "CVE-2021-44228", "--llm-mode", "off", "-o", "json", "--out-dir", str(out))
    report = check_json_report(scored.assert_clean().report(out, ".json"), "score")
    assert any("CVE-2021-44228" in f["subject"] for f in report["findings"])


def test_intel_update_refuses_plain_http(gva: Gva) -> None:
    gva("intel", "update", "-s", "kev", "--url", f"kev=http://{LOOPBACK}:9/kev.json").assert_clean(2)
