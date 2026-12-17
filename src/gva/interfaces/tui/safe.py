"""Turning untrusted strings into text that is safe to put on a terminal screen.

Anything a target, a log line or a model can influence goes through ``Safe.text``. It strips
terminal escape sequences and control characters, caps the length, and returns a
``rich.text.Text`` so nothing is ever parsed as Rich markup.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from rich.text import Text


class Safe:
    """Makes dynamic strings literal, printable and bounded."""

    DEFAULT_LIMIT: ClassVar[int] = 4000

    # OSC (title changes, hyperlinks), CSI (cursor, colours), and any other ESC sequence.
    _ESCAPES: ClassVar[re.Pattern[str]] = re.compile(
        r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
        r"|\x1b\[[0-?]*[ -/]*[@-~]?"
        r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)?"
        r"|\x1b[@-Z\\-_]?"
    )
    # C0 and C1 controls except newline and tab, plus DEL.
    _CONTROLS: ClassVar[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
    # Zero-width characters, bidi marks, embeddings, overrides and isolates, the Arabic letter
    # mark, the Mongolian vowel separator, the BOM, and Unicode tag characters (invisible text
    # that can smuggle instructions past a reader).
    _INVISIBLES: ClassVar[re.Pattern[str]] = re.compile(
        r"[\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
    )
    # Unicode line and paragraph separators; some terminals treat them as a line break.
    _SEPARATORS: ClassVar[re.Pattern[str]] = re.compile(r"[\u2028\u2029]")

    @classmethod
    def clean(cls, value: Any, limit: int | None = None, oneline: bool = False) -> str:
        """Return ``value`` as a plain string with escapes, controls and invisibles removed.

        ``oneline`` also turns newlines and tabs into spaces, for table cells and grid labels.
        """
        cap = cls.DEFAULT_LIMIT if limit is None else limit
        if value is None:
            return ""
        if isinstance(value, bytes):
            value = value[: cap * 4].decode("utf-8", errors="replace")
        elif not isinstance(value, str):
            value = str(value)
        # Cut first so a megabyte of input never reaches the regexes; keep a little slack
        # because stripping shortens the string.
        text = value[: cap * 2]
        text = cls._ESCAPES.sub("", text)
        text = cls._CONTROLS.sub("", text)
        text = cls._INVISIBLES.sub("", text)
        text = cls._SEPARATORS.sub("\n", text)
        if oneline:
            text = text.replace("\n", " ").replace("\t", " ")
        # Lone surrogates cannot be encoded by the terminal driver.
        text = text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
        if len(text) > cap or len(value) > cap * 2:
            dropped = max(len(value) - cap, 1)
            text = f"{text[:cap]}…[truncated {dropped} chars]"
        return text

    @classmethod
    def text(cls, value: Any, limit: int | None = None, style: str = "", oneline: bool = False) -> Text:
        """Return ``value`` as a literal ``Text``; brackets are never read as markup."""
        return Text(cls.clean(value, limit, oneline), style=style)
