"""The launcher: pick a tool or workflow, fill its inputs, and build a ``LaunchRequest``."""

from __future__ import annotations

from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Checkbox, Input, OptionList, Static
from textual.widgets.option_list import Option

from gva.interfaces.tui.backend import TuiBackend
from gva.interfaces.tui.models import LaunchRequest, ToolInfo, WorkflowInfo
from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.theme import Look


class LaunchView(Horizontal):
    """Left: everything that can run. Right: the form for the highlighted entry."""

    def __init__(self, backend: TuiBackend) -> None:
        super().__init__(id="launch-view")
        self._backend = backend
        self.entries: list[ToolInfo | WorkflowInfo] = []
        self.current: int | None = None
        self.error_plain = ""
        self.description_plain = ""

    def compose(self) -> ComposeResult:
        yield OptionList(id="picker")
        with VerticalScroll(id="form"):
            yield Static(id="launch-desc")
            yield Vertical(id="fields", classes="fields")
            yield Static("Scope file (optional)", classes="field-label")
            yield Input(placeholder="path/to/scope.yaml", id="launch-scope")
            yield Static("Providers (comma separated, blank for the configured ones)", classes="field-label")
            yield Input(placeholder="claude, openai", id="launch-providers")
            yield Static("LLM mode (blank for automatic)", classes="field-label")
            yield Input(placeholder="blind-reveal, seeded or off", id="launch-llm")
            yield Checkbox("Allow intrusive checks", id="launch-intrusive")
            yield Static(id="launch-error", classes="error-line")

    async def on_mount(self) -> None:
        await self.reload()

    async def reload(self) -> None:
        palette = Look.palette(self.app)
        picker = self.query_one("#picker", OptionList)
        picker.clear_options()
        self.entries = [*self._backend.tools(), *self._backend.workflows()]
        for index, entry in enumerate(self.entries):
            label = Safe.text(entry.name, 28, oneline=True)
            if isinstance(entry, WorkflowInfo):
                label.append("  workflow", style=palette.muted)
            elif not entry.available:
                label.append("  unavailable", style=palette.muted)
            else:
                label.append(f"  {entry.tier}", style=palette.muted)
            picker.add_option(Option(label, id=f"e{index}"))
        if self.entries:
            picker.highlighted = 0
            await self._select(0)
        else:
            self.current = None
            self._describe(Text("Nothing to run yet. Install a tool extra or add a workflow file.", style=palette.muted))

    async def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        event.stop()
        await self._select(event.option_index)

    async def _select(self, index: int) -> None:
        if not 0 <= index < len(self.entries):
            return
        self.current = index
        entry = self.entries[index]
        palette = Look.palette(self.app)
        desc = Safe.text(entry.name, style="bold")
        fields = self.query_one("#fields", Vertical)
        await fields.remove_children()
        widgets: list[Static | Input] = []
        if isinstance(entry, WorkflowInfo):
            desc.append("\n")
            desc.append_text(Safe.text(entry.description or "Workflow", style=palette.muted))
            widgets.append(Static("Inputs (key=value, comma separated)", classes="field-label"))
            widgets.append(Input(placeholder="domain=example.com", id="fld0"))
        else:
            desc.append("\n")
            desc.append_text(Safe.text(entry.summary, style=palette.muted))
            if not entry.available:
                desc.append("\n")
                desc.append_text(Safe.text(f"Cannot run: {entry.status}", style=palette.accent))
            else:
                for i, field in enumerate(entry.fields):
                    suffix = " (required)" if field.required else ""
                    widgets.append(Static(Safe.text(f"{field.name}{suffix}", 60, oneline=True), classes="field-label"))
                    widgets.append(Input(placeholder="value", id=f"fld{i}"))
        self._describe(desc)
        self._show_error("")
        if widgets:
            await fields.mount(*widgets)

    def _describe(self, text: Text) -> None:
        self.description_plain = text.plain
        self.query_one("#launch-desc", Static).update(text)

    def _show_error(self, message: str) -> None:
        self.error_plain = message
        self.query_one("#launch-error", Static).update(Safe.text(message))

    def request_launch(self) -> LaunchRequest | None:
        """Validate the form. Returns the request, or ``None`` after showing what is wrong."""
        if self.current is None:
            self._show_error("Pick a tool or workflow first.")
            return None
        entry = self.entries[self.current]
        scope_raw = self.query_one("#launch-scope", Input).value.strip()
        providers = [p.strip() for p in self.query_one("#launch-providers", Input).value.split(",") if p.strip()]
        llm = self.query_one("#launch-llm", Input).value.strip() or None
        intrusive = self.query_one("#launch-intrusive", Checkbox).value
        common = {
            "scope_path": Path(scope_raw).expanduser() if scope_raw else None,
            "allow_intrusive": intrusive,
            "llm_mode": llm,
            "providers": providers,
        }
        if isinstance(entry, WorkflowInfo):
            pairs = self.query_one("#fld0", Input).value
            inputs: dict[str, str] = {}
            for chunk in (c for c in pairs.split(",") if c.strip()):
                key, sep, value = chunk.partition("=")
                if not sep or not key.strip():
                    self._show_error(f"'{chunk.strip()}' is not key=value.")
                    return None
                inputs[key.strip()] = value.strip()
            self._show_error("")
            return LaunchRequest(kind="workflow", name=entry.name, inputs=inputs, workflow_path=entry.path, **common)
        if not entry.available:
            self._show_error(f"{entry.name} cannot run: {entry.status}")
            return None
        inputs = {}
        for i, field in enumerate(entry.fields):
            value = self.query_one(f"#fld{i}", Input).value.strip()
            if value:
                inputs[field.name] = value
            elif field.required:
                self._show_error(f"{field.name} is required.")
                return None
        if entry.tier == "intrusive" and not intrusive:
            self._show_error(f"{entry.name} is intrusive. Tick 'Allow intrusive checks' to run it.")
            return None
        self._show_error("")
        return LaunchRequest(kind="tool", name=entry.name, inputs=inputs, **common)
