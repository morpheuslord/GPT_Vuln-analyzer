import json
from pathlib import Path

from tests.fixtures.pcap.builder import PcapBuilder
from tests.tools.pcap.conftest import analyse


def kinds(hits) -> set[str]:
    return {h.kind for h in hits}


def test_http_basic_detected_and_value_not_stored(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"GET / HTTP/1.1\r\nAuthorization: Basic aHVudGVyMjpodW50ZXIy\r\n\r\n")
    _, _, hits, report = analyse(b, tmp_path)
    assert kinds(hits) == {"http_basic"}
    blob = json.dumps([h.model_dump() for h in hits]) + report.model_dump_json()
    assert "aHVudGVyMjpodW50ZXIy" not in blob


def test_http_form_password_detected(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"POST /login HTTP/1.1\r\n\r\nusername=bob&password=hunter2")
    _, _, hits, report = analyse(b, tmp_path)
    assert kinds(hits) == {"http_form"} and hits[0].username_present and hits[0].secret_length == 7
    assert "hunter2" not in report.model_dump_json()


def test_ftp_user_pass(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 21, b"USER bob\r\nPASS hunter2\r\n")
    _, _, hits, _ = analyse(b, tmp_path)
    assert kinds(hits) == {"ftp"} and hits[0].username_present


def test_word_user_in_html_is_not_a_credential(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"", b"<html>Enter your username and password to log in. user pass</html>")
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
    sample = next(s for s in samples if s.frame == hits[0].frame)
    masked = CredentialDetector().mask(sample.data, hits)
    assert b"hunter2" not in masked and b"[REDACTED-CRED]" in masked
