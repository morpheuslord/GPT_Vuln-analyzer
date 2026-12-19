"""The smaller screens: help, run diff, scope check and intel status."""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Input, Static

from gva.core.findings import Finding
from gva.core.results import Diff
from gva.errors import RECOVERABLE_ERRORS
from gva.interfaces.tui.backend import TuiBackend
from gva.interfaces.tui.models import ScopeVerdict, SnapshotAge
from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.theme import Look


class HelpScreen(ModalScreen[None]):
    """The keymap, one keypress away."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "close", "Close"),
        Binding("question_mark", "close", "Close", show=False),
        Binding("q", "close", "Close", show=False),
    ]

    KEYS = (
        ("1 to 6", "Switch view: Launch, Progress, Ledger, Diff, Scope, Intel"),
        ("ctrl+r", "Run the selected tool or workflow"),
        ("escape", "Cancel the running run, or close a filter or this help"),
        ("up, down, j, k", "Move through lists"),
        ("enter", "Choose the highlighted item"),
        ("e", "Ledger: show or hide the evidence for a finding"),
        ("h", "Ledger: switch between findings and hypotheses"),
        ("d", "Ledger: cycle the reconciliation-state filter"),
        ("/", "Ledger: filter by text"),
        ("r", "Intel: reload the snapshot ages"),
        ("t", "Switch between the dark and light theme"),
        ("ctrl+p", "Command palette: every action by name"),
        ("q", "Quit"),
    )

    def compose(self) -> ComposeResult:
        body = Text("Keys\n\n", style="bold")
        for key, meaning in self.KEYS:
            body.append(f"{key:<16}", style="bold")
            body.append(f"{meaning}\n")
        with Vertical(id="help-box"):
            yield Static(body)

    def action_close(self) -> None:
        self.dismiss(None)


class DiffView(VerticalScroll):
    """What is new, unchanged and resolved since the previous run of the same name."""

    MAX_ROWS = 500

    def __init__(self) -> None:
        super().__init__(id="diff-body")
        self.diff: Diff | None = None
        self.run_name = ""
        self.plain = ""

    def compose(self) -> ComposeResult:
        yield Static(id="diff-text")

    def on_mount(self) -> None:
        self.redraw()

    def load(self, run_name: str, diff: Diff | None) -> None:
        self.run_name = run_name
        self.diff = diff
        self.redraw()

    def redraw(self) -> None:
        palette = Look.palette(self.app)
        out = Text()
        if self.diff is None:
            out.append("No comparison yet.\n", style=palette.text)
            out.append(
                "Finish a run and its findings are compared with the previous run of the same name.",
                style=palette.muted,
            )
        else:
            out.append(Safe.text(f"Changes in {self.run_name}\n\n", style="bold"))
            sections = (("New", self.diff.new), ("Unchanged", self.diff.unchanged), ("Resolved", self.diff.resolved))
            for heading, rows in sections:
                self._section(out, heading, rows)
            if not (self.diff.new or self.diff.unchanged or self.diff.resolved):
                out.append("No findings in either run.\n", style=palette.muted)
        self.plain = out.plain
        self.query_one("#diff-text", Static).update(out)

    def _section(self, out: Text, heading: str, rows: list[Finding]) -> None:
        palette = Look.palette(self.app)
        out.append(f"{heading} ({len(rows)})\n", style="bold")
        if not rows:
            out.append("  none\n\n", style=palette.muted)
            return
        for finding in rows[: self.MAX_ROWS]:
            out.append("  ")
            out.append_text(Look.badge(finding.state, palette, glyph_only=True))
            out.append(" ")
            out.append_text(Look.severity(finding.severity, palette))
            out.append(Safe.text(f"  {finding.subject}  {finding.title}\n"))
        if len(rows) > self.MAX_ROWS:
            out.append(f"  and {len(rows) - self.MAX_ROWS} more\n", style=palette.muted)
        out.append("\n")


class ScopeView(Vertical):
    """Ask whether a target is in scope before running anything against it."""

    def __init__(self, backend: TuiBackend) -> None:
        super().__init__(id="scope-view")
        self._backend = backend
        self.plain = ""
        self.verdict: ScopeVerdict | None = None

    def compose(self) -> ComposeResult:
        yield Static("Check a target against a scope file before you run anything.", classes="muted")
        yield Static("Target", classes="field-label")
        yield Input(placeholder="api.example.com, 10.0.0.5 or a URL", id="scope-target")
        yield Static("Scope file (optional)", classes="field-label")
        yield Input(placeholder="path/to/scope.yaml", id="scope-file")
        yield Static(id="scope-result")

    def on_mount(self) -> None:
        self._show(Text("Type a target and press enter.", style=Look.palette(self.app).muted))

    def redraw(self) -> None:
        if self.verdict is not None:
            self._render_verdict(self.verdict)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.check()

    def check(self) -> None:
        palette = Look.palette(self.app)
        target = self.query_one("#scope-target", Input).value.strip()
        if not target:
            self.verdict = None
            self._show(Text("Enter a target to check.", style=palette.accent))
            return
        raw = self.query_one("#scope-file", Input).value.strip()
        path = Path(raw).expanduser() if raw else None
        try:
            self.verdict = self._backend.scope_check(target, path)
        except RECOVERABLE_ERRORS as exc:
            self.verdict = None
            self._show(Safe.text(f"Could not check the scope: {exc}", style=palette.accent))
            return
        self._render_verdict(self.verdict)

    def _render_verdict(self, verdict: ScopeVerdict) -> None:
        palette = Look.palette(self.app)
        out = Text()
        if verdict.allowed:
            out.append("In scope  ", style="bold")
        else:
            out.append("Out of scope  ", style=f"bold {palette.accent}")
        out.append_text(Safe.text(verdict.target))
        out.append("\n")
        out.append_text(Safe.text(verdict.detail, style=palette.muted))
        self._show(out)

    def _show(self, text: Text) -> None:
        self.plain = text.plain
        self.query_one("#scope-result", Static).update(text)


class IntelView(VerticalScroll):
    """How fresh the offline intel snapshots are."""

    def __init__(self, backend: TuiBackend) -> None:
        super().__init__(id="intel-body")
        self._backend = backend
        self.plain = ""
        self.snapshots: list[SnapshotAge] = []

    BINDINGS: ClassVar[list[BindingType]] = [Binding("r", "reload", "Reload")]

    def compose(self) -> ComposeResult:
        yield Static(id="intel-text")

    def on_mount(self) -> None:
        self.reload()

    def action_reload(self) -> None:
        self.reload()

    def redraw(self) -> None:
        self.reload()

    def reload(self) -> None:
        palette = Look.palette(self.app)
        out = Text()
        try:
            self.snapshots = self._backend.intel_status()
        except RECOVERABLE_ERRORS as exc:
            self.snapshots = []
            out.append_text(Safe.text(f"Could not read the intel store: {exc}", style=palette.accent))
            self._show(out)
            return
        if not self.snapshots or all(s.age_days is None for s in self.snapshots):
            out.append("No snapshots yet.\n", style=palette.text)
            out.append("Run `gva intel update` to download them, then press r.", style=palette.muted)
            self._show(out)
            return
        for snap in self.snapshots:
            out.append_text(Safe.text(f"{snap.name}  "))
            if snap.age_days is None:
                out.append("not downloaded\n", style=palette.muted)
            elif snap.stale:
                out.append(f"{snap.age_days:.1f} days  ▲ stale\n", style=f"bold {palette.accent}")
            else:
                out.append(f"{snap.age_days:.1f} days  fresh\n", style=palette.text)
        self._show(out)

    def _show(self, text: Text) -> None:
        self.plain = text.plain
        self.query_one("#intel-text", Static).update(text)
