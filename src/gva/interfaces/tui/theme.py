"""Colours, themes and the badge vocabulary of the TUI.

Two themes: ``harbour`` (dark, blue-black with a lamp-amber accent) and ``chalk`` (light,
cool grey). Amber is spent only on focus and on things a person has to look at: conflicts
and findings flagged for review. Severity is one warm ramp rather than a rainbow, and every
reconciliation state carries a glyph and a word so colour is never the only signal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from rich.text import Text
from textual.theme import Theme

from gva.core.findings import ReconciliationState, Severity

if TYPE_CHECKING:
    from textual.app import App


@dataclass(frozen=True)
class Palette:
    """The colours dynamic text is drawn with, for one theme."""

    text: str
    muted: str
    accent: str
    failure: str
    severity: dict[Severity, str]


HARBOUR = Theme(
    name="harbour",
    primary="#7fa6b8",
    secondary="#5c7482",
    accent="#e3a857",
    warning="#e3a857",
    error="#ff6b5b",
    success="#8fb3a0",
    foreground="#cfd8dc",
    background="#12171c",
    surface="#1a2129",
    panel="#222b34",
    dark=True,
)

CHALK = Theme(
    name="chalk",
    primary="#3f6f86",
    secondary="#5b6b75",
    accent="#9a5b0a",
    warning="#9a5b0a",
    error="#b3261e",
    success="#3d6b57",
    foreground="#1d262d",
    background="#eef1f2",
    surface="#e2e7ea",
    panel="#d6dde1",
    dark=False,
)

DARK_PALETTE = Palette(
    text="#cfd8dc",
    muted="#8797a2",
    accent="#e3a857",
    failure="#ff6b5b",
    severity={
        Severity.INFO: "#8797a2",
        Severity.LOW: "#a9b4bb",
        Severity.MEDIUM: "#d9a066",
        Severity.HIGH: "#e8805f",
        Severity.CRITICAL: "bold #ff6b5b",
    },
)

LIGHT_PALETTE = Palette(
    text="#1d262d",
    muted="#5b6b75",
    accent="#9a5b0a",
    failure="#b3261e",
    severity={
        Severity.INFO: "#5b6b75",
        Severity.LOW: "#46555f",
        Severity.MEDIUM: "#8a5a14",
        Severity.HIGH: "#a8421f",
        Severity.CRITICAL: "bold #b3261e",
    },
)


class Look:
    """How findings, states and severities are drawn."""

    DARK_NAME: ClassVar[str] = HARBOUR.name
    LIGHT_NAME: ClassVar[str] = CHALK.name

    # glyph, word. The word is what a screen reader or a colour-blind reader relies on.
    BADGES: ClassVar[dict[ReconciliationState, tuple[str, str]]] = {
        ReconciliationState.AGREE: ("◆", "agree"),
        ReconciliationState.DET_ONLY: ("■", "rules only"),
        ReconciliationState.DET_DISPUTED: ("◪", "rules disputed"),
        ReconciliationState.LLM_ONLY_SUPPORTED: ("◇", "models only, supported"),
        ReconciliationState.LLM_ONLY_UNVERIFIED: ("◌", "hypothesis"),
        ReconciliationState.CONFLICT: ("⚑", "conflict"),
    }

    @staticmethod
    def palette(app: App[object]) -> Palette:
        """The palette for whichever theme the app is showing."""
        return LIGHT_PALETTE if app.theme == CHALK.name else DARK_PALETTE

    @classmethod
    def glyph(cls, state: ReconciliationState) -> str:
        return cls.BADGES[state][0]

    @classmethod
    def badge(cls, state: ReconciliationState, palette: Palette, glyph_only: bool = False) -> Text:
        glyph, word = cls.BADGES[state]
        style = palette.text
        if state == ReconciliationState.CONFLICT:
            style = f"bold {palette.accent}"
        elif state in (ReconciliationState.LLM_ONLY_UNVERIFIED, ReconciliationState.DET_DISPUTED):
            style = f"italic {palette.muted}"
        return Text(glyph if glyph_only else f"{glyph} {word}", style=style)

    @staticmethod
    def severity(severity: Severity, palette: Palette) -> Text:
        return Text(severity.name.lower(), style=palette.severity[severity])
