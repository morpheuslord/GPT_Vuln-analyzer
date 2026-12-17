"""Tests for the standards deny-list and allow-lists."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.intel.standards import Standards


@pytest.fixture(scope="module")
def standards() -> Standards:
    return Standards.load()


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("Enable TLS 1.0 for old clients", "TLS-OLD"),
        ("Please allow SSLv3 on the load balancer", "TLS-OLD"),
        ("set X-XSS-Protection: 1", "XXSS"),
        ("use alg none", "JWT-NONE"),
        ('configure the token with "alg": "none"', "JWT-NONE"),
        ("Keep RC4 enabled for legacy", "CIPHER-WEAK"),
        ("add Public-Key-Pins to the response", "HPKP"),
        ("set the Expect-CT header", "EXPECT-CT"),
        ("use rsa-sha1 for DKIM signing", "DKIM-SHA1"),
        ("prefer md5 for password hashing", "MD5-PASSWORD"),
        ("switch to TLS 1.1", "TLS-OLD"),
    ],
)
def test_deny_rules_fire_on_recommendations(standards: Standards, text: str, rule: str) -> None:
    assert rule in standards.deprecated_advice(text)


@pytest.mark.parametrize(
    "text",
    [
        "Disable TLS 1.0",
        "remove RC4",
        "TLS 1.0 is enabled, which is bad",
        "",
        "Use TLS 1.3 everywhere",
        "Stop supporting SSLv3",
        "Do not enable TLS 1.0",
        "Never use RC4",
        "avoid using alg none",
        "Use HTTPS. TLS 1.0 is bad",
        "Use HTTPS\nTLS 1.0 is bad",
        "Don't allow SSLv3",
        "enable TLS 1.3, disable TLS 1.0",
    ],
)
def test_deny_rules_ignore_negations(standards: Standards, text: str) -> None:
    assert standards.deprecated_advice(text) == []


def test_verb_too_far_from_pattern_does_not_fire(standards: Standards) -> None:
    text = "enable logging and then after a very long list of other unrelated things RC4 appears"
    assert standards.deprecated_advice(text) == []


def test_multiple_rules_reported_once_each(standards: Standards) -> None:
    hits = standards.deprecated_advice("enable TLS 1.0, enable SSLv3 and set X-XSS-Protection: 1")
    assert sorted(hits) == ["TLS-OLD", "XXSS"]


def test_case_insensitive_and_hostile_input(standards: Standards) -> None:
    assert "TLS-OLD" in standards.deprecated_advice("ENABLE TLSV1.0")
    big = "enable " + "a" * 200_000
    assert standards.deprecated_advice(big) == []
    assert standards.deprecated_advice("\x00‮ enable ퟿") == []


def test_known_rfc_and_header(standards: Standards) -> None:
    for number in (5321, 6376, 6797, 7208, 7469, 7489, 7519, 7525, 8446, 8461, 8725, 8996, 9325, 9700):
        assert standards.known_rfc(number)
    assert not standards.known_rfc(999_999)
    assert not standards.known_rfc(-1)
    assert standards.known_header("Content-Security-Policy")
    assert standards.known_header("strict-transport-security")
    assert standards.known_header("X-FRAME-OPTIONS")
    assert standards.known_header("Content-Type")
    assert not standards.known_header("X-Totally-Made-Up")
    assert not standards.known_header("")


def test_version_is_set(standards: Standards) -> None:
    assert standards.version


def test_load_custom_path(tmp_path: Path) -> None:
    path = tmp_path / "s.toml"
    path.write_text(
        'version = "9"\nrfcs = [1]\nheaders = ["X-A"]\n'
        '[[deny]]\nid = "BAD"\npattern = "foo"\nexplain = "no"\n',
        encoding="utf-8",
    )
    custom = Standards.load(path)
    assert custom.version == "9"
    assert custom.known_rfc(1)
    assert custom.known_header("x-a")
    assert custom.deprecated_advice("use foo") == ["BAD"]


def test_load_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        Standards.load(tmp_path / "nope.toml")


def test_load_malformed_toml_raises_config_error(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text("not = [valid", encoding="utf-8")
    with pytest.raises(ConfigError):
        Standards.load(path)


def test_load_bad_regex_or_missing_keys_raises_config_error(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('version = "1"\n[[deny]]\nid = "X"\npattern = "("\nexplain = "e"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        Standards.load(path)
    path.write_text('[[deny]]\nid = "X"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        Standards.load(path)


def test_enable_with_legacy_wording_fires(standards: Standards) -> None:
    assert standards.deprecated_advice("Enable TLS 1.0 for legacy clients") == ["TLS-OLD"]


def test_huge_repetitive_input_finishes_quickly(standards: Standards) -> None:
    started = time.monotonic()
    standards.deprecated_advice("rc4 " * 100_000)
    assert time.monotonic() - started < 5
