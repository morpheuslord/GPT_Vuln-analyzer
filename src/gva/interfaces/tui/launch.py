"""The launcher: pick a tool or workflow, fill its inputs, and build a ``LaunchRequest``."""

from __future__ import annotations

from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Checkbox, Input, OptionList, Static
from textual.widgets.option_list import Option

from gva.errors import RECOVERABLE_ERRORS
from gva.interfaces.tui.backend import TuiBackend
from gva.interfaces.tui.models import MFA_FIELD, FieldInfo, LaunchRequest, ToolInfo, WorkflowInfo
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
        self.field_labels: list[str] = []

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
        try:
            self.entries = [*self._backend.tools(), *self._backend.workflows()]
        except RECOVERABLE_ERRORS as exc:  # a broken registry must not take the whole UI down
            self.entries = []
            self.current = None
            self._describe(Safe.text(f"Could not list tools and workflows: {exc}", style=palette.accent))
            return
        for index, entry in enumerate(self.entries):
            label = Safe.text(entry.name, 28, oneline=True)
            if isinstance(entry, WorkflowInfo):
                label.append("  workflow", style=palette.muted)
            elif not entry.available:
                label.append("  unavailable", style=palette.muted)
            else:
                label.append_text(Safe.text(f"  {entry.tier}", 20, style=palette.muted, oneline=True))
            picker.add_option(Option(label, id=f"e{index}"))
        if self.entries:
            picker.highlighted = 0
            await self._select(0)
        else:
            self.current = None
            empty = "Nothing to run yet. Install a tool extra or add a workflow file."
            self._describe(Text(empty, style=palette.muted))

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
            desc.append(
                "\nScope, providers and LLM mode come from the workflow file. If a step needs an MFA code,"
                " you are asked for it in a hidden prompt.",
                style=palette.muted,
            )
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
                    label = Safe.text(f"{field.name}{suffix}", 60, oneline=True)
                    if field.secret:
                        # Secrets never get a plain field; the app asks for them masked on ctrl+r.
                        label.append("  asked for in a hidden prompt when the run starts", style=palette.muted)
                    widgets.append(Static(label, classes="field-label"))
                    if not field.secret:
                        widgets.append(Input(placeholder="value", id=f"fld{i}"))
        self._describe(desc)
        self._show_error("")
        self.field_labels = [str(w.content) for w in widgets if isinstance(w, Static)]
        if widgets:
            await fields.mount(*widgets)

    def _describe(self, text: Text) -> None:
        self.description_plain = text.plain
        self.query_one("#launch-desc", Static).update(text)

    def _show_error(self, message: str) -> None:
        self.error_plain = message
        self.query_one("#launch-error", Static).update(Safe.text(message))

    def _field_value(self, index: int) -> str | None:
        """The text in form field ``index``, or ``None`` while the form is being rebuilt."""
        matches = self.query(f"#fld{index}").filter("Input")
        return matches.first(Input).value if matches else None

    def show_error(self, message: str) -> None:
        """Show a problem with the launch under the form."""
        self._show_error(message)

    def tool_info(self, name: str) -> ToolInfo | None:
        """The listed tool with this name, if there is one."""
        return next((e for e in self.entries if isinstance(e, ToolInfo) and e.name == name), None)

    def mfa_field_for(self, request: LaunchRequest) -> FieldInfo | None:
        """The MFA field to ask for before this run starts, or ``None`` when it needs none up front."""
        if request.kind != "tool":
            return None
        info = self.tool_info(request.name)
        return info.mfa_field if info is not None else None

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
            if scope_raw or providers or llm:
                self._show_error(
                    "A workflow takes its scope, providers and LLM mode from its own file. Clear those fields."
                )
                return None
            pairs = self._field_value(0)
            if pairs is None:
                self._show_error("The form is still loading. Try again.")
                return None
            inputs: dict[str, str] = {}
            for chunk in (c for c in pairs.split(",") if c.strip()):
                key, sep, value = chunk.partition("=")
                key = key.strip()
                if not sep or not key:
                    # Echo only the key: the value may be something the user did not mean to show.
                    self._show_error(f"'{key or chunk.strip()[:40]}' is not key=value.")
                    return None
                if key == MFA_FIELD:
                    self._show_error("Do not type the MFA code here. You are asked for it in a hidden prompt.")
                    return None
                inputs[key] = value.strip()
            self._show_error("")
            return LaunchRequest(
                kind="workflow", name=entry.name, inputs=inputs, workflow_path=entry.path, allow_intrusive=intrusive
            )
        if not entry.available:
            self._show_error(f"{entry.name} cannot run: {entry.status}")
            return None
        inputs = {}
        for i, field in enumerate(entry.fields):
            if field.secret:
                continue
            raw = self._field_value(i)
            if raw is None:
                self._show_error("The form is still loading. Try again.")
                return None
            value = raw.strip()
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
