"""The masked prompt that asks for a one-time MFA code before (or again after) a run.

Runs started from the TUI are never interactive, because a tool cannot read stdin while
Textual owns the terminal. Instead the code is asked for here, up front, in a password field,
and handed to the run as the ``mfa_token`` input. It is held as a ``SecretStr`` from the
moment the user presses enter: it is never shown, logged, put in a notification or saved.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from pydantic import SecretStr
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Input, Static

from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.theme import Look


@dataclass(frozen=True)
class MfaAnswer:
    """The user went ahead. ``token`` is ``None`` when they left an optional code empty."""

    token: SecretStr | None


class MfaPrompt(ModalScreen[MfaAnswer | None]):
    """Ask for an MFA code in a masked field. Escape dismisses with ``None``: do not run."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "cancel", "Cancel")]

    # Real one-time codes are short; this only stops a pasted novel.
    MAX_LENGTH: ClassVar[int] = 256

    def __init__(self, run_name: str, required: bool, reason: str = "") -> None:
        super().__init__(id="mfa-prompt")
        self._run_name = run_name
        self._required = required
        self._reason = reason
        self.message_plain = ""
        self.error_plain = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="mfa-box"):
            yield Static(id="mfa-message")
            yield Input(placeholder="code", password=True, max_length=self.MAX_LENGTH, id="mfa-code")
            yield Static(id="mfa-error", classes="error-line")

    def on_mount(self) -> None:
        palette = Look.palette(self.app)
        message = Safe.text(f"{self._run_name} needs an MFA code", 80, style="bold", oneline=True)
        message.append("\n")
        if self._reason:
            message.append(f"{self._reason}\n", style=palette.text)
        if self._required:
            message.append("Type the code and press enter. Escape cancels the run.", style=palette.muted)
        else:
            message.append(
                "Type the code and press enter, or leave it empty if this run needs none. Escape cancels the run.",
                style=palette.muted,
            )
        self.message_plain = message.plain
        self.query_one("#mfa-message", Static).update(message)
        self.query_one("#mfa-code", Input).focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        # Keep every keystroke of the code inside this screen.
        event.stop()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        value = event.value.strip()
        event.input.value = ""
        if not value:
            if self._required:
                self._show_error("Enter the code, or press escape to cancel the run.")
                return
            self.dismiss(MfaAnswer(token=None))
            return
        self.dismiss(MfaAnswer(token=SecretStr(value)))

    def action_cancel(self) -> None:
        self.query_one("#mfa-code", Input).value = ""
        self.dismiss(None)

    def _show_error(self, message: str) -> None:
        self.error_plain = message
        self.query_one("#mfa-error", Static).update(Text(message))
