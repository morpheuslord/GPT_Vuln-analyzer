import json
from pathlib import Path

import pytest

pytest.importorskip("scapy")  # the capture builder needs the optional pcap extra
from tests.fixtures.pcap.builder import PcapBuilder
from tests.tools.pcap.conftest import analyse


def kinds(hits) -> set[str]:
    return {h.kind for h in hits}


def test_http_basic_detected_and_value_not_stored(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session(
        "10.0.0.1", "10.0.0.2", 5000, 80, b"GET / HTTP/1.1\r\nAuthorization: Basic aHVudGVyMjpodW50ZXIy\r\n\r\n"
    )
    _, _, hits, report = analyse(b, tmp_path)
    assert kinds(hits) == {"http_basic"}
    blob = json.dumps([h.model_dump() for h in hits]) + report.model_dump_json()
    assert "aHVudGVyMjpodW50ZXIy" not in blob


def test_http_form_password_detected(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session(
        "10.0.0.1", "10.0.0.2", 5000, 80, b"POST /login HTTP/1.1\r\n\r\nusername=bob&password=hunter2"
    )
    _, _, hits, report = analyse(b, tmp_path)
    assert kinds(hits) == {"http_form"} and hits[0].username_present and hits[0].secret_length == 7
    assert "hunter2" not in report.model_dump_json()


def test_ftp_user_pass(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 21, b"USER bob\r\nPASS hunter2\r\n")
    _, _, hits, _ = analyse(b, tmp_path)
    assert kinds(hits) == {"ftp"} and hits[0].username_present


def test_word_user_in_html_is_not_a_credential(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session(
        "10.0.0.1", "10.0.0.2", 5000, 80, b"", b"<html>Enter your username and password to log in. user pass</html>"
    )
    _, _, hits, _ = analyse(b, tmp_path)
    assert hits == []


def test_telnet_login_detected(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.tcp_packet("10.0.0.2", "10.0.0.1", 23, 5000, b"Password: ")
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 23, b"s3cret\r\n")
    _, _, hits, _ = analyse(b, tmp_path)
    assert kinds(hits) == {"telnet"} and hits[0].secret_length == 6


def test_binary_noise_does_not_crash(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, bytes(range(256)) * 4)
    _, _, hits, _ = analyse(b, tmp_path)
    assert hits == []


def test_mask_removes_secret(tmp_path: Path) -> None:
    from gva.tools.pcap.credentials import CredentialDetector

    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"POST / HTTP/1.1\r\n\r\npassword=hunter2&x=1")
    _, samples, hits, _ = analyse(b, tmp_path)
    masked = CredentialDetector().mask_samples(samples, hits)
    blob = b"".join(s.data for s in masked)
    assert b"hunter2" not in blob and b"[REDACTED-CRED]" in blob and b"&x=1" in blob


def test_overlapping_ranges_are_merged() -> None:
    from gva.tools.pcap.credentials import MASK, CredentialDetector

    assert CredentialDetector.mask(b"0123456789", [(2, 6), (4, 8)]) == b"01" + MASK + b"89"
    assert CredentialDetector.mask(b"abc", []) == b"abc"


def masked_text(tmp_path: Path, b: PcapBuilder) -> tuple[list, bytes]:
    from gva.tools.pcap.credentials import CredentialDetector

    _, samples, hits, _ = analyse(b, tmp_path)
    return hits, b"".join(s.data for s in CredentialDetector().mask_samples(samples, hits))


def test_header_split_across_segments_is_still_masked(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, b"GET / HTTP/1.1\r\nAuthorization: Basic aHVudGVy")
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, b"MjpodW50ZXIy\r\n\r\n")
    hits, blob = masked_text(tmp_path, b)
    assert kinds(hits) == {"http_basic"} and len(hits[0].spans) == 2
    assert b"aHVudGVy" not in blob and b"MjpodW50ZXIy" not in blob


def test_bearer_token_reported_and_masked(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session(
        "10.0.0.1", "10.0.0.2", 5000, 8000, b"GET / HTTP/1.1\r\nAuthorization: Bearer eyJhbGciOi.zzz\r\n\r\n"
    )
    hits, blob = masked_text(tmp_path, b)
    assert kinds(hits) == {"http_auth"} and hits[0].reportable and b"eyJhbGciOi" not in blob


def test_cookies_and_tokens_masked_but_not_reported(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session(
        "10.0.0.1", "10.0.0.2", 5000, 80,
        b"GET /cb?access_token=tok123 HTTP/1.1\r\nCookie: sid=cookie456\r\nX-Api-Key: key789\r\n\r\n",
        b'HTTP/1.1 200 OK\r\nSet-Cookie: s=srv999\r\n\r\n{"refresh_token": "ref000"}',
    )  # fmt: skip
    hits, blob = masked_text(tmp_path, b)
    for secret in (b"tok123", b"cookie456", b"key789", b"srv999", b"ref000"):
        assert secret not in blob
    assert hits and not any(h.reportable for h in hits)
    report = analyse(b, tmp_path)[3]
    assert "PCAP-CRED-001" not in {f.rule_id for f in report.findings}


def test_json_password_and_url_userinfo(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session(
        "10.0.0.1", "10.0.0.2", 5000, 80,
        b'POST /api HTTP/1.1\r\n\r\n{"user": "bob", "password": "hunt\\"er2"} see ftp://bob:s3cr3t@files.example/x',
    )  # fmt: skip
    hits, blob = masked_text(tmp_path, b)
    assert {"http_form", "url_userinfo"} <= kinds(hits)
    assert b"hunt" not in blob and b"s3cr3t" not in blob


def test_smtp_auth_login_exchange_masked(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 25, b"AUTH LOGIN\r\n")
    b.tcp_packet("10.0.0.2", "10.0.0.1", 25, 5000, b"334 VXNlcm5hbWU6\r\n")
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 25, b"Ym9i\r\n")
    b.tcp_packet("10.0.0.2", "10.0.0.1", 25, 5000, b"334 UGFzc3dvcmQ6\r\n")
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 25, b"aHVudGVyMg==\r\n")
    b.tcp_packet("10.0.0.2", "10.0.0.1", 25, 5000, b"235 ok\r\n")
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 25, b"MAIL FROM:<a@b.example>\r\n")
    hits, blob = masked_text(tmp_path, b)
    assert kinds(hits) == {"smtp_auth"} and len(hits) == 2
    assert b"aHVudGVyMg==" not in blob and b"MAIL FROM" in blob


def test_telnet_password_typed_one_key_per_packet(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.tcp_packet("10.0.0.2", "10.0.0.1", 23, 5000, b"Password: ")
    for ch in b"s3cret":
        b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 23, bytes([ch]))
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 23, b"\r\n")
    b.tcp_packet("10.0.0.1", "10.0.0.2", 5000, 23, b"ls -la\r\n")
    hits, blob = masked_text(tmp_path, b)
    assert kinds(hits) == {"telnet"} and sum(h.secret_length for h in hits) == 6
    assert sorted(h.frame for h in hits) == [2, 3, 4, 5, 6, 7]  # every keystroke, not just the first
    assert b"ls -la" in blob


def test_hostile_backtracking_payload_is_fast(tmp_path: Path) -> None:
    import time

    evil = b"Authorization:" + b" " * 3000 + b"x" + b"password=" * 400 + b'"token"' + b":" * 3000
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, evil[:4000])
    start = time.monotonic()
    analyse(b, tmp_path)
    assert time.monotonic() - start < 5
