import time

import pytest

pytest.importorskip("textual")

from rich.text import Text  # noqa: E402

from gva.interfaces.tui.safe import Safe  # noqa: E402


def test_plain_text_unchanged():
    assert Safe.clean("hello world") == "hello world"


def test_markup_stays_literal():
    text = Safe.text("[bold red]x[/]")
    assert isinstance(text, Text)
    assert text.plain == "[bold red]x[/]"
    assert not text.spans


def test_unbalanced_markup_does_not_raise():
    assert Safe.text("[/]").plain == "[/]"
    assert Safe.text("[[[").plain == "[[["


@pytest.mark.parametrize(
    "raw",
    [
        "\x1b[31mred\x1b[0m",
        "\x1b]0;owned\x07red",
        "\x1b]8;;http://evil\x1b\\red",
        "\x1b[2J\x1b[Hred",
        "\x1bPdevice\x1b\\red",
    ],
)
def test_escape_sequences_removed(raw):
    cleaned = Safe.clean(raw)
    assert "\x1b" not in cleaned
    assert cleaned.endswith("red")
    assert "owned" not in cleaned


def test_controls_removed_newline_and_tab_kept():
    assert Safe.clean("a\x00b\x07c\x85d\x7fe\nf\tg") == "abcde\nf\tg"


def test_bidi_and_zero_width_removed():
    assert Safe.clean("a\u202eb\u2066c\u200bd\ufeffe") == "abcde"


def test_truncation_is_visible():
    cleaned = Safe.clean("x" * 100, limit=10)
    assert cleaned.startswith("x" * 10)
    assert "truncated" in cleaned


@pytest.mark.parametrize("value", [None, 42, 3.5, b"bytes\xff", {"a": [1, 2]}, ["x"], object()])
def test_non_strings_are_coerced(value):
    assert isinstance(Safe.clean(value), str)


def test_none_is_empty():
    assert Safe.clean(None) == ""


def test_huge_input_is_bounded_and_fast():
    start = time.perf_counter()
    cleaned = Safe.clean("\x1b[31m" * 200_000 + "y" * 1_000_000)
    assert time.perf_counter() - start < 2
    assert len(cleaned) < 10_000


def test_lone_surrogate_survives():
    assert isinstance(Safe.clean("a\ud800b"), str)


def test_style_applies_to_text_not_markup():
    assert Safe.text("hi", style="bold").style == "bold"


def test_truncated_escape_at_the_cut_does_not_leak():
    assert "\x1b" not in Safe.clean("a" * 10 + "\x1b[3", limit=10)


def test_oneline_flattens_newlines_and_tabs():
    assert Safe.clean("a\nb\tc", oneline=True) == "a b c"
    assert Safe.text("a\nb", oneline=True).plain == "a b"


def test_tag_characters_and_other_invisibles_removed():
    smuggled = "ok" + "".join(chr(0xE0000 + ord(c)) for c in "run rm") + "\u061c\u180e!"
    assert Safe.clean(smuggled) == "ok!"


def test_unicode_line_separators_become_newlines_or_spaces():
    assert Safe.clean("a\u2028b\u2029c") == "a\nb\nc"
    assert Safe.clean("a\u2028b", oneline=True) == "a b"


def test_eight_bit_csi_cannot_start_a_sequence():
    assert "\x9b" not in Safe.clean("\x9b31mred")
