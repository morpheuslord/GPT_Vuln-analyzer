"""Turning foreign text into Sigma values, and checking regexes before they reach DuckDB."""

from __future__ import annotations

import re
import warnings
from typing import ClassVar

__all__ = ["Re2Regex", "SigmaText"]


class SigmaText:
    """Sigma gives ``*``, ``?`` and ``\\`` a meaning inside values; foreign formats do not."""

    @staticmethod
    def literal(text: str) -> str:
        """``text`` with backslash, ``*`` and ``?`` escaped, so Sigma reads it back as written."""
        return text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


class Re2Regex:
    """One check for every loader that carries a regex: can RE2 (the DuckDB engine) run it?

    The detection backend refuses patterns over 4000 characters, Python's ``re`` must parse them (pySigma
    does), and RE2 itself rejects a few things Python accepts: look-around, back references, possessive
    or nested quantifiers and repeat counts above 1000.
    """

    MAX_LENGTH = 4000  # same cap as the detection backend, so a rule that loads also compiles
    MAX_REPEAT = 1000
    UNSUPPORTED_ESCAPES = "gGkKRXZhH"
    UNSUPPORTED_GROUPS: ClassVar[dict[str, str]] = {
        "=": "lookahead",
        "!": "lookahead",
        ">": "atomic group",
        "|": "branch reset",
        "#": "inline comment",
        "R": "recursion",
        "&": "named recursion",
        "'": "quoted group name",
        "(": "conditional",
    }
    REPEAT: ClassVar[re.Pattern[str]] = re.compile(r"\{(\d+)(?:,(\d*))?\}")
    FLAG_GROUP: ClassVar[re.Pattern[str]] = re.compile(r"^\(\?([A-Za-z]*)(?:-([A-Za-z]*))?\)")

    @staticmethod
    def escape(text: str) -> str:
        """``re.escape`` without the backslash before whitespace, which RE2 does not accept."""
        return re.sub(r"\\(\s)", r"\1", re.escape(text))

    @classmethod
    def problem(cls, pattern: str) -> str | None:
        """Why RE2 cannot run ``pattern``, or None when it looks fine."""
        if len(pattern) > cls.MAX_LENGTH:
            return f"longer than {cls.MAX_LENGTH} characters"
        problem = cls._scan(pattern)
        if problem:
            return problem
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # "possible nested set" and friends are only advice
                re.compile(pattern)
        except (re.error, RecursionError, OverflowError, ValueError):
            return "invalid regular expression"
        return None

    @classmethod
    def case_insensitive(cls, pattern: str) -> str | None:
        """``pattern`` with the ``i`` flag set in a single leading flag group, or None when that is not possible."""
        found = cls.FLAG_GROUP.match(pattern)
        if found is None:
            return "(?i)" + pattern
        on, off = found.group(1), found.group(2)
        if "i" in on:
            return pattern
        if off is not None:
            return None
        return f"(?i{on})" + pattern[found.end() :]

    @classmethod
    def _scan(cls, pattern: str) -> str | None:
        i, n = 0, len(pattern)
        in_class = False
        quantified = lazy = False  # the previous token was a quantifier (and was already made lazy)
        while i < n:
            ch = pattern[i]
            nxt = pattern[i + 1] if i + 1 < n else ""
            if ch == "\\":
                if not in_class:
                    if nxt.isdigit() and nxt != "0":
                        return "backreference"
                    if nxt and nxt in cls.UNSUPPORTED_ESCAPES:
                        return f"escape \\{nxt}"
                quantified = lazy = False
                i += 2
                continue
            if in_class:
                in_class = ch != "]"
                i += 1
                continue
            step = 1
            if ch == "[":
                in_class = True
                quantified = lazy = False
                if nxt == "^":
                    step = 2
                if pattern[i + step : i + step + 1] == "]":
                    step += 1
            elif ch == "(" and nxt == "?":
                group = pattern[i + 2 : i + 4]
                if group[:1] in cls.UNSUPPORTED_GROUPS:
                    return cls.UNSUPPORTED_GROUPS[group[:1]]
                if group[:1] == "<" and group[1:2] in ("=", "!"):
                    return "lookbehind"
                if group[:1] == "P" and group[1:2] in ("=", ">"):
                    return "named backreference or recursion"
                if group[:1].isdigit() or group[:1] == "+":
                    return "recursion"
                quantified = lazy = False
                step = 2  # the "?" belongs to the group opener, not to a quantifier
            elif ch in "*+?":
                if quantified and not (ch == "?" and not lazy):
                    return "nested or possessive quantifier"
                lazy = quantified  # a "?" right after a quantifier makes it lazy
                quantified = True
            elif ch == "{" and (repeat := cls.REPEAT.match(pattern, i)) is not None:
                if quantified:
                    return "nested quantifier"
                counts = [int(g) for g in repeat.groups() if g]
                if any(count > cls.MAX_REPEAT for count in counts):
                    return f"repeat count above {cls.MAX_REPEAT}"
                quantified, lazy = True, False
                step = repeat.end() - i
            else:
                quantified = lazy = False
            i += step
        return None
