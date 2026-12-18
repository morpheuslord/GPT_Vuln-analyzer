"""The plain-words helpers behind every host tool's coverage record."""

from __future__ import annotations

from gva.tools import coverage_words as words


def test_numbers_and_sizes_read_plainly() -> None:
    assert words.count(48210) == "48,210"
    assert words.size(512) == "512 B"
    assert words.size(3482) == "3.4 KB"
    assert words.size(12_900_000) == "12.3 MB"
    assert words.plural(1, "file") == "1 file"
    assert words.plural(2, "entry", "entries") == "2 entries"


def test_time_range() -> None:
    assert words.time_range(1_766_044_800, 1_766_131_200) == "2025-12-18 08:00:00 to 2025-12-19 08:00:00 UTC"
    assert words.time_range(1_766_044_800, 1_766_044_800) == "2025-12-18 08:00:00 UTC"
    assert words.time_range(1_766_044_800, 1_766_044_800.5) == "2025-12-18 08:00:00 UTC (under a second)"
    assert words.time_range(None, None) is None
    assert words.when(0) is None
    assert words.when(1e20) is None  # out of range is "no time", not a crash


def test_mix_and_names_cap_long_lists() -> None:
    assert words.mix({"tcp": 5, "udp": 9}) == "udp (9), tcp (5)"
    assert words.mix({}) == "none"
    assert words.mix({str(i): i for i in range(10)}, limit=2) == "9 (9), 8 (8), +8 more"
    assert words.names(["a", "b", "c"], limit=2) == "a, b, +1 more"


def test_sample_line_masks_secrets_and_control_characters() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    line = words.sample_line(
        f"login user=bob password=hunter2 token={jwt}\x1b[31m Authorization: Bearer abcdef123456 "
        "sessionid=s3ss cookie=c00k https://u:pw@host/ md5=5f4dcc3b5aa765d61d8327deb882cf99"
    )
    for secret in ("hunter2", jwt[:12], "abcdef123456", "s3ss", "c00k", ":pw@", "5f4dcc3b5aa765d61d8327deb882cf99"):
        assert secret not in line
    assert "\x1b" not in line and "\n" not in line
    assert "login user=bob" in line


def test_sample_line_is_short_even_for_a_cut_token() -> None:
    line = words.sample_line("x " * 5 + "eyJhbGciOiJIUzI1NiJ9." + "A" * 400)
    assert len(line) <= words.SAMPLE_CHARS + 3
    assert "eyJhbGciOi" not in line
