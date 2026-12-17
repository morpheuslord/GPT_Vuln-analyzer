import time

import pytest

from gva.errors import ConfigError
from gva.tools.hashes.strength import Blocklist, NistPolicy, StrengthEstimator


def test_known_weak_scores_low():
    estimator = StrengthEstimator()
    for weak in ("password", "qwerty123", "123456"):
        assert estimator.estimate(weak).score <= 1
    assert estimator.estimate("Password1!").score <= 2


def test_long_random_scores_high():
    features = StrengthEstimator().estimate("kT9#vLq2!zXm8@Rw4$Nb")
    assert features.score == 4 and features.guesses_log10 > 10 and features.length == 20


def test_features_never_contain_password():
    secret = "Zq7!canaryPW-unique"
    features = StrengthEstimator().estimate(secret, context=["alice"])
    assert "canary" not in features.model_dump_json() and secret not in repr(features)


def test_empty_password():
    features = StrengthEstimator().estimate("")
    assert features.score == 0 and features.length == 0


def test_unicode_and_emoji():
    assert StrengthEstimator().estimate("пароль🔥🔥🔥").length == 9


def test_10k_char_password_bounded_time():
    start = time.monotonic()
    features = StrengthEstimator().estimate("ab" * 5000)
    assert time.monotonic() - start < 5 and features.length == 10000


def test_blocklist_case_insensitive_and_extra_file(tmp_path):
    assert "PassWord" in Blocklist.load() and "123456" in Blocklist.load()
    assert "zzz-not-common-9f2" not in Blocklist.load()
    extra = tmp_path / "extra.txt"
    extra.write_text("Zzz-Breached-9f2\n\n  spaced  \n", encoding="utf-8")
    loaded = Blocklist.load(extra)
    assert "zzz-breached-9f2" in loaded and "spaced" in loaded and "" not in loaded


def test_missing_or_hostile_extra_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError):
        Blocklist.load(tmp_path / "nope.txt")
    with pytest.raises(ConfigError):
        Blocklist.load(tmp_path)
    binary = tmp_path / "bin.txt"
    binary.write_bytes(b"\xff\xfe\x00\x01\nabc\n" + b"\x80" * 300_000 + b"\ntail\n")
    loaded = Blocklist.load(binary)
    assert "abc" in loaded and "tail" in loaded
    assert len(loaded) == len(Blocklist.load()) + 3  # the 300 kB line is skipped, not stored


def test_extra_blocklist_without_newlines_is_read_in_bounded_pieces(tmp_path):
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\x00" * 2_000_000)
    assert len(Blocklist.load(blob)) == len(Blocklist.load())


def test_non_string_membership_is_false():
    assert 5 not in Blocklist.load()


def rules(password, **kwargs):
    context = kwargs.pop("context", ())
    return {v.rule_id for v in NistPolicy(**kwargs).check(password, Blocklist.load(), context)}


def test_single_factor_minimum_is_15_and_mfa_is_8():
    assert "GVA-PW-001" in rules("a" * 14)
    assert "GVA-PW-001" not in rules("a" * 15)
    assert "GVA-PW-001" not in rules("x9" * 5, mfa=True)
    assert "GVA-PW-001" in rules("short", mfa=True)


def test_blocklisted_and_context():
    assert "GVA-PW-002" in rules("password")
    assert "GVA-PW-003" in rules("my-alice-secret-phrase", context=["Alice"])
    assert "GVA-PW-003" not in rules("my-alice-secret-phrase", context=["al"])


def test_no_composition_rule_complaints():
    assert rules("correct horse battery staple") == set()
