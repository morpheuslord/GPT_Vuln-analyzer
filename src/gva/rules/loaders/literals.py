"""Turning plain text into a Sigma value that matches exactly that text."""

from __future__ import annotations

__all__ = ["SigmaText"]


class SigmaText:
    """Sigma gives ``*``, ``?`` and ``\\`` a meaning inside values; foreign formats do not."""

    @staticmethod
    def literal(text: str) -> str:
        """``text`` with backslash, ``*`` and ``?`` escaped, so Sigma reads it back as written."""
        return text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
