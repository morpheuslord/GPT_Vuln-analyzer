"""SecretMasker: every secret shape is masked, the line keeps its shape, plain logs stay plain."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from gva.ingest.redact import REDACTED, SecretMasker

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ingest"

# A made-up 40 character value shaped like an AWS secret key.
FAKE_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"


@pytest.mark.parametrize(
    ("text", "hidden"),
    [
        ("key AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE"),
        ("temp ASIAQWERTYUIOPASDFGH used", "ASIAQWERTYUIOPASDFGH"),
        (f"aws_secret_access_key = {FAKE_SECRET_KEY}", FAKE_SECRET_KEY),
        (f'"SecretAccessKey": "{FAKE_SECRET_KEY}"', FAKE_SECRET_KEY),
        ('"sessionToken": "IQoJb3JpZ2luX2VjEXAMPLETOKEN+/="', "IQoJb3JpZ2luX2VjEXAMPLETOKEN+/="),
        ("Authorization: Bearer abcdef0123456789.xyz", "abcdef0123456789.xyz"),
        ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
        (f"cookie={JWT}; path=/", JWT),
        ("DefaultEndpointsProtocol=https;AccountKey=abc123def456==;EndpointSuffix=x", "abc123def456=="),
        ("SharedAccessSignature=sv=2020&sig=ZmFrZQ%3D%3D", "ZmFrZQ%3D%3D"),
        ("https://acct.blob.core.windows.net/c/b?sv=2020&sig=ZmFrZXNpZw%3D&se=1", "ZmFrZXNpZw%3D"),
        ('{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEv\\n-----END PRIVATE KEY-----\\n"}', "MIIEv"),
        ("login password=hunter2 ok", "hunter2"),
        ('{"passwd": "hunter2"}', "hunter2"),
        ("api_key: abcdef123456", "abcdef123456"),
        ("apikey=abcdef123456&x=1", "abcdef123456"),
        ("client_secret=s3cr3tvalue", "s3cr3tvalue"),
        ("token=deadbeefcafe", "deadbeefcafe"),
        ("pwd:topsecret", "topsecret"),
    ],
)
def test_each_pattern_masks(text: str, hidden: str) -> None:
    masked, count = SecretMasker().mask(text)
    assert hidden not in masked
    assert REDACTED in masked
    assert count >= 1


def test_pem_block_cut_out() -> None:
    text = "before -----BEGIN RSA PRIVATE KEY-----\nMIIEsecret\nmore\n-----END RSA PRIVATE KEY----- after"
    masked, count = SecretMasker().mask(text)
    assert "MIIEsecret" not in masked and masked.startswith("before ") and masked.endswith(" after")
    assert count == 1
    unterminated, _ = SecretMasker().mask("x -----BEGIN PRIVATE KEY-----\nMIIEsecret never ends")
    assert "MIIEsecret" not in unterminated
    certificate = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----"
    assert SecretMasker().mask(certificate) == (certificate, 0)


def test_mask_keeps_line_shape() -> None:
    line = "2026-12-16 user=alice password=hunter2 src=198.51.100.7 key=AKIAIOSFODNN7EXAMPLE"
    masked = SecretMasker().mask_text(line)
    assert masked == "2026-12-16 user=alice password=REDACTED src=198.51.100.7 key=REDACTED"
    record = json.dumps({"user": "alice", "token": "abc123456789"})
    assert json.loads(SecretMasker().mask_text(record)) == {"user": "alice", "token": REDACTED}


def test_mask_fields_by_key_and_value() -> None:
    fields = {
        "eventName": "GetSessionToken",
        "requestParameters": {"password": "hunter2", "nested": [{"secretValue": "x"}, "AKIAIOSFODNN7EXAMPLE"]},
        "count": 3,
        "flag": True,
        "tokenType": "Bearer",
        "empty_password": "",
    }
    masked = SecretMasker().mask_fields(fields)
    assert masked["eventName"] == "GetSessionToken"
    assert masked["requestParameters"]["password"] == REDACTED
    assert masked["requestParameters"]["nested"] == [{"secretValue": REDACTED}, REDACTED]
    assert masked["count"] == 3 and masked["flag"] is True
    assert masked["tokenType"] == "Bearer"
    assert masked["empty_password"] == ""


def test_mask_fields_depth_capped() -> None:
    node: dict[str, object] = {"leaf": "x"}
    for _ in range(200):
        node = {"n": node}
    masked = SecretMasker().mask_fields(node)
    depth = 0
    while isinstance(masked, dict):
        masked = masked["n"] if "n" in masked else masked["leaf"]
        depth += 1
    assert masked == REDACTED and depth <= SecretMasker.MAX_DEPTH + 1


def test_no_false_positive_on_plain_logs() -> None:
    masker = SecretMasker()
    text = (FIXTURES / "cloudtrail/good.json").read_text(encoding="utf-8")
    masked, count = masker.mask(text)
    assert count == 1 and "AKIAIOSFODNN7EXAMPLE" not in masked
    assert masked.replace(REDACTED, "AKIAIOSFODNN7EXAMPLE") == text
    for relative in ("vpc_flow/good.log", "web_access/access.log", "syslog/auth.log", "zeek_tsv/conn.log"):
        plain = (FIXTURES / relative).read_text(encoding="utf-8")
        assert masker.mask(plain) == (plain, 0)


def test_already_masked_is_not_counted_again() -> None:
    once, first = SecretMasker().mask("password=hunter2")
    twice, second = SecretMasker().mask(once)
    assert once == twice and first == 1 and second == 0


def test_hostile_input_is_fast() -> None:
    masker = SecretMasker()
    started = time.monotonic()
    for text in (
        "password=" * 20_000,
        "-----BEGIN " * 20_000,
        "eyJ" + "a" * 100_000 + ".",
        "Bearer " + "x" * 200_000,
        "AKIA" * 50_000,
    ):
        masker.mask(text)
    assert time.monotonic() - started < 5
