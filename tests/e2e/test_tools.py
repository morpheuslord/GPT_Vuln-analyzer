"""Every registered tool through the real ``gva scan`` command, models off, loopback only."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.core.evidence import Severity
from tests.e2e import datagen
from tests.e2e.conftest import Gva, check_json_report, require_binary, require_module, titles
from tests.e2e.targets import LOOPBACK, OPENAPI, TlsTarget, WebTarget

SCAN = ("--llm-mode", "off", "--progress", "plain", "--no-color")


def scan(gva: Gva, tool: str, *args: str, timeout: float = 120) -> tuple[dict, Path]:
    """Run one tool with a JSON report and return the parsed report and its folder."""
    out = gva.root / f"report-{tool}"
    result = gva("scan", tool, *args, *SCAN, "-o", "json", "--out-dir", str(out), timeout=timeout).assert_clean()
    assert f"started {tool}" in result.stderr and f"finished {tool}" in result.stderr
    assert "run " in result.stdout and "findings," in result.stdout
    return check_json_report(result.report(out, ".json"), tool), out


def test_tools_lists_every_tool_as_ok(gva: Gva) -> None:
    result = gva("tools").assert_clean()
    names = {line.split()[0] for line in result.stdout.splitlines() if line.strip()}
    expected = {"api", "config", "correlate", "dns", "geo", "hashes", "http", "ingest", "jwt", "logs"}
    expected |= {"nmap", "pcap", "score", "subdomains", "tls"}
    assert expected <= names
    # A tool whose external program (nmap) is not installed here may say so; anything else is broken.
    broken = [
        line
        for line in result.stdout.splitlines()
        if "unavailable" in line and "pcap" not in line and "needs the program" not in line
    ]
    assert not broken


def test_nmap_against_loopback_with_lab_scope(gva: Gva, web: WebTarget, loopback_scope: Path) -> None:
    """The owner's lab-scope case: real nmap XML (with its DOCTYPE) must parse, not be refused."""
    require_binary("nmap")
    report, _ = scan(
        gva, "nmap", "--target", LOOPBACK, "-i", "profile=1", "-i", f"ports={web.port}", "--scope", str(loopback_scope)
    )
    assert report["errors"] == {}


def test_nmap_outside_the_scope_is_refused_before_running(gva: Gva, loopback_scope: Path) -> None:
    result = gva("scan", "nmap", "--target", "192.0.2.10", "--scope", str(loopback_scope), *SCAN)
    result.assert_clean(2)
    assert "not covered by any allow rule" in result.stderr


def test_http_finds_reflected_cors_and_missing_headers(gva: Gva, web: WebTarget) -> None:
    report, _ = scan(gva, "http", "--target", web.url, "-i", "timeout=10")
    found = " | ".join(titles(report))
    assert "Content-Security-Policy" in found
    assert "reflected with credentials" in found
    assert "httponly" in found.lower()


def test_tls_builtin_engine_against_self_signed(gva: Gva, tls: TlsTarget) -> None:
    args = ("-i", f"port={tls.port}", "-i", "engine=builtin", "-i", "timeout=10")
    report, _ = scan(gva, "tls", "--target", LOOPBACK, *args)
    found = " | ".join(titles(report))
    assert "not trusted" in found
    assert "expires within" in found


def test_dns_on_a_name_that_does_not_exist_reports_nothing_missing(gva: Gva) -> None:
    """A .invalid name never resolves; its absent SPF/DMARC/CAA must not become findings."""
    report, _ = scan(gva, "dns", "--target", "gva-e2e.invalid", "-i", "probe_dkim=false", "-i", "check_mta_sts=false")
    assert report["findings"] == []


def test_subdomains_offline_wordlist(gva: Gva, tmp_path: Path) -> None:
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\napi\nmail\n", encoding="utf-8")
    scan(
        gva,
        "subdomains",
        "--target",
        "gva-e2e.invalid",
        "-i",
        "use_ct=false",
        "-i",
        f"wordlist={wordlist}",
        "-i",
        "probe_takeover=false",
    )


def test_geo_on_loopback_asks_no_provider(gva: Gva) -> None:
    result = gva("scan", "geo", "--target", LOOPBACK, *SCAN).assert_clean()
    assert "0 public address" in result.stderr


def test_api_from_openapi_file(gva: Gva, web: WebTarget, tmp_path: Path) -> None:
    spec = datagen.openapi_file(tmp_path / "openapi.json", OPENAPI)
    report, _ = scan(gva, "api", "--target", web.url.rstrip("/"), "-i", f"spec_path={spec}", "-i", "max_requests=20")
    assert "Object ID is a sequential integer" in titles(report)


def test_hashes_file(gva: Gva, tmp_path: Path) -> None:
    report, _ = scan(gva, "hashes", "--target", str(datagen.hashes_file(tmp_path / "dump.txt")))
    assert {"md5", "ntlm"} <= {word for title in titles(report) for word in title.split()}


def test_jwt_none_algorithm(gva: Gva) -> None:
    token = datagen.none_jwt()
    report, out = scan(gva, "jwt", "--target", token)
    assert report["findings"]
    assert token not in (out / next(out.iterdir()).name).read_text(encoding="utf-8")


def test_logs_password_guessing(gva: Gva, tmp_path: Path) -> None:
    report, _ = scan(gva, "logs", "--target", str(datagen.syslog_auth(tmp_path / "auth.log")))
    assert any(f["severity"] >= Severity.HIGH for f in report["findings"])


def test_config_audit_sshd(gva: Gva, tmp_path: Path) -> None:
    report, _ = scan(gva, "config", "--target", str(datagen.sshd_config(tmp_path / "sshd_config")))
    assert any(f["severity"] == Severity.CRITICAL for f in report["findings"])


def test_pcap_written_with_scapy(gva: Gva, tmp_path: Path) -> None:
    require_module("scapy")
    capture = datagen.pcap_with_cleartext(tmp_path / "cleartext.pcap")
    report, out = scan(gva, "pcap", "--target", str(capture))
    assert any("Cleartext credentials" in t for t in titles(report))
    text = next(out.iterdir()).read_text(encoding="utf-8")
    assert datagen.FAKE_PASSWORD not in text


def test_pcap_captured_live_on_loopback(gva: Gva, web: WebTarget, tmp_path: Path) -> None:
    """Capture real loopback traffic with tcpdump (needs capture rights), then triage it."""
    import os
    import subprocess
    import time

    import httpx

    require_module("scapy")
    tcpdump = require_binary("tcpdump")
    capture = tmp_path / "live.pcap"
    # As root, tcpdump drops to its own user and could not write into pytest's private folder.
    keep_user = ["-Z", "root"] if os.geteuid() == 0 else []
    proc = subprocess.Popen(  # noqa: S603
        [tcpdump, "-i", "lo", "-U", "--immediate-mode", *keep_user, "-w", str(capture), f"tcp port {web.port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(1.0)
        if proc.poll() is not None:
            pytest.skip("tcpdump cannot capture here (no capture rights)")
        with httpx.Client(trust_env=False, timeout=5) as client:
            client.get(web.url, headers={"Authorization": "Basic YWRtaW46ZTJlLW5vdC1yZWFs"})
        time.sleep(0.5)
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    if not capture.exists() or capture.stat().st_size <= 24:
        pytest.skip("tcpdump wrote no packets")
    report, _ = scan(gva, "pcap", "--target", str(capture))
    assert any("Cleartext credentials" in t for t in titles(report))


def test_score_and_correlate_on_a_recorded_run(gva: Gva, web: WebTarget) -> None:
    out = gva.root / "first"
    first = gva("scan", "http", "--target", web.url, *SCAN, "-o", "json", "--out-dir", str(out)).assert_clean()
    run_id = check_json_report(first.report(out, ".json"))["run"]["run_id"]
    scored, _ = scan(gva, "score", "--run", run_id)
    assert scored["findings"]
    scan(gva, "correlate", "--run", run_id)
    cve, _ = scan(gva, "score", "--cve", "CVE-2021-44228")
    assert cve["errors"] == {}


def test_list_inputs_and_bad_inputs_are_usage_errors(gva: Gva) -> None:
    result = gva("scan", "http", "--target", "not a url", *SCAN)
    result.assert_clean(2)
    result = gva("scan", "nope", *SCAN)
    result.assert_clean(2)


def test_report_formats_from_scan_and_report_command(gva: Gva, web: WebTarget) -> None:
    """One scan writes json, md, html and sarif; ``gva report`` renders the stored run again."""
    import json

    formats = {"json": ".json", "md": ".md", "html": ".html", "sarif": ".sarif"}
    out = gva.root / "formats"
    flags = [part for fmt in formats for part in ("-o", fmt)]
    result = gva("scan", "http", "--target", web.url, *SCAN, *flags, "--out-dir", str(out)).assert_clean()
    paths = {fmt: result.report(out, suffix) for fmt, suffix in formats.items()}
    report = check_json_report(paths["json"], "http")
    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report["findings"])
    assert "<html" in paths["html"].read_text(encoding="utf-8").lower()
    assert report["findings"][0]["title"] in paths["md"].read_text(encoding="utf-8")
    run_id = report["run"]["run_id"]
    again = gva.root / "again"
    rendered = gva("report", "--run", run_id, *flags, "--out-dir", str(again)).assert_clean()
    for suffix in formats.values():
        assert rendered.report(again, suffix).read_text(encoding="utf-8").strip()
    listed = gva("findings", "list", "--run", run_id).assert_clean()
    assert f"{len(report['findings'])} findings" in listed.stdout
    gva("findings", "diff", "--run", run_id).assert_clean()


def test_scope_check_command(gva: Gva, loopback_scope: Path) -> None:
    assert "in scope" in gva("scope", "check", LOOPBACK, "--scope", str(loopback_scope)).assert_clean().stdout
    gva("scope", "check", "192.0.2.1", "--scope", str(loopback_scope)).assert_clean(2)
