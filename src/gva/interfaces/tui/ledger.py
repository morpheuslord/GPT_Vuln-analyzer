"""The findings ledger: a list on the left, and on the right the two statements side by side.

The left column of a statement is what the deterministic rules saw. The right column is what
the models argued. Between them sits a narrow gutter carrying the reconciliation glyph.
Findings are ordered by deterministic severity, never by model confidence.
"""

from __future__ import annotations

from typing import ClassVar

from rich.text import Text
from textual.actions import SkipAction
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import DataTable, Input, Static

from gva.core.evidence import Fact
from gva.core.findings import Finding, ProviderView, ReconciliationState
from gva.core.results import RunResult
from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.theme import Look, Palette
from gva.report.base import ReportWriter


class LedgerView(Horizontal):
    """Browse findings (or hypotheses) and read both analyses of each one."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("e", "evidence", "Evidence"),
        Binding("h", "hypotheses", "Hypotheses"),
        Binding("d", "state_filter", "State filter"),
        Binding("slash", "text_filter", "Filter"),
        Binding("escape", "close_filter", "Close filter", show=False),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
    ]

    STATE_ORDER: ClassVar[tuple[ReconciliationState, ...]] = tuple(ReconciliationState)

    def __init__(self) -> None:
        super().__init__(id="ledger-view")
        self.result: RunResult | None = None
        self.show_hypotheses = False
        self.evidence_open = False
        self.state_filter: ReconciliationState | None = None
        self.text_filter = ""
        self.listed: list[Finding] = []
        self.head_plain = ""
        self.statement_head_plain = ""
        self.rules_plain = ""
        self.models_plain = ""
        self.evidence_plain = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="ledger-left"):
            yield Static(id="ledger-head")
            yield Input(placeholder="Filter by subject or title", id="ledger-filter")
            yield DataTable(id="ledger-table", cursor_type="row", zebra_stripes=False)
        with VerticalScroll(id="statement"):
            yield Static(id="stmt-head")
            with Horizontal(id="cols"):
                yield Static(id="rules")
                yield Static(id="gutter")
                yield Static(id="models")
            yield Static(id="evidence")

    def on_mount(self) -> None:
        table = self.query_one("#ledger-table", DataTable)
        for label in ("State", "Severity", "Subject", "Title"):
            table.add_column(label)
        self.query_one("#evidence", Static).display = False
        self.redraw()

    # ---- data ----

    def load(self, result: RunResult | None) -> None:
        self.result = result
        self.show_hypotheses = False
        self.evidence_open = False
        self.state_filter = None
        self.text_filter = ""
        self._rebuild(keep_cursor=False)

    def redraw(self) -> None:
        """Draw again for the current theme, keeping the highlighted finding."""
        self._rebuild(keep_cursor=True)

    def _rebuild(self, keep_cursor: bool) -> None:
        """Rebuild the list and the statement for the current filters and theme."""
        palette = Look.palette(self.app)
        table = self.query_one("#ledger-table", DataTable)
        cursor = table.cursor_row if keep_cursor and table.row_count else 0
        table.clear()
        self.listed = []
        if self.result is None:
            self._set_head(Text("No findings yet. Press 1, pick a tool, then ctrl+r.", style=palette.muted))
            self._show_statement(None)
            return
        source = self.result.ledger.hypotheses if self.show_hypotheses else self.result.ledger.findings
        needle = self.text_filter.casefold()
        rows = [
            f
            for f in source
            if (self.state_filter is None or f.state == self.state_filter)
            and (not needle or needle in f.subject.casefold() or needle in f.title.casefold())
        ]
        rows.sort(key=lambda f: (-int(f.severity), f.state.value, f.subject, f.title))
        self.listed = rows
        for index, finding in enumerate(rows):
            table.add_row(
                Look.badge(finding.state, palette),
                Look.severity(finding.severity, palette),
                Safe.text(finding.subject, 80, oneline=True),
                Safe.text(finding.title, 120, oneline=True),
                key=str(index),
            )
        self._set_head(self._head_text(len(rows), len(source), palette))
        cursor = cursor if 0 <= cursor < len(rows) else 0
        if rows:
            table.move_cursor(row=cursor)
        self._show_statement(rows[cursor] if rows else None)

    def _head_text(self, shown: int, total: int, palette: Palette) -> Text:
        kind = "Hypotheses, not findings" if self.show_hypotheses else "Findings"
        out = Text(f"{kind}  {shown} of {total}", style="bold")
        if self.state_filter is not None:
            out.append(f"  state: {Look.BADGES[self.state_filter][1]}", style=palette.accent)
        if self.text_filter:
            out.append_text(Safe.text(f"  text: {self.text_filter}", 60, style=palette.accent, oneline=True))
        if shown == 0:
            out.append("\n")
            noun = "hypotheses" if self.show_hypotheses else "findings"
            message = "Nothing matches this filter." if total else f"No {noun} in this run."
            out.append(message, style=palette.muted)
        return out

    def _set_head(self, text: Text) -> None:
        self.head_plain = text.plain
        self.query_one("#ledger-head", Static).update(text)

    # ---- the two statements ----

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        event.stop()
        row = event.cursor_row
        self._show_statement(self.listed[row] if 0 <= row < len(self.listed) else None)

    def _show_statement(self, finding: Finding | None) -> None:
        palette = Look.palette(self.app)
        head, rules, models, gutter = Text(), Text(), Text(), Text()
        if finding is None:
            head.append("Select a finding to read both analyses.", style=palette.muted)
            evidence = Text()
        else:
            head.append_text(Safe.text(finding.title, 200, style="bold", oneline=True))
            head.append("\n")
            head.append_text(Look.badge(finding.state, palette))
            head.append("  ")
            head.append_text(Look.severity(finding.severity, palette))
            head.append_text(Safe.text(f"  {finding.subject}", 120, style=palette.muted, oneline=True))
            if finding.needs_review:
                head.append("  needs review", style=f"bold {palette.accent}")
            rules = self._rules_text(finding, palette)
            models = self._models_text(finding, palette)
            gutter = Look.badge(finding.state, palette, glyph_only=True)
            evidence = self._evidence_text(finding, palette)
        self.statement_head_plain = head.plain
        self.rules_plain, self.models_plain, self.evidence_plain = rules.plain, models.plain, evidence.plain
        self.query_one("#stmt-head", Static).update(head)
        self.query_one("#rules", Static).update(rules)
        self.query_one("#models", Static).update(models)
        self.query_one("#gutter", Static).update(gutter)
        self.query_one("#evidence", Static).update(evidence)

    def _facts(self) -> dict[str, Fact]:
        found: dict[str, Fact] = {}
        if self.result is not None:
            for report in self.result.reports:
                for fact in report.facts:
                    found.setdefault(fact.fact_id, fact)
        return found

    def _rules_text(self, finding: Finding, palette: Palette) -> Text:
        out = Text("What the rules saw\n\n", style="bold")
        det = finding.det_finding
        if det is None:
            out.append("No rule fired. The models raised this on their own.", style=palette.muted)
            return out
        out.append_text(Safe.text(f"{det.rule_id}", 80, style="bold", oneline=True))
        out.append_text(Safe.text(f"  {det.rule_source} v{det.rule_version}", 80, style=palette.muted, oneline=True))
        out.append("\n")
        out.append(f"rule confidence {det.rule_confidence:.2f}\n\n", style=palette.muted)
        out.append_text(Safe.text(det.description or finding.summary))
        credit = ReportWriter.attribution(finding)
        if credit:
            out.append("\n")
            out.append_text(Safe.text(credit, 400, style=palette.muted, oneline=True))
        facts = self._facts()
        if finding.fact_refs:
            out.append("\n\nFacts\n", style="bold")
            for ref in finding.fact_refs:
                out.append_text(self._fact_line(ref, facts, palette))
        if det.remediation:
            out.append("\nFix\n", style="bold")
            out.append_text(Safe.text(det.remediation))
        ids = [x for x in ([finding.cwe] if finding.cwe else []) + finding.cves]
        if ids:
            out.append("\n")
            out.append_text(Safe.text(", ".join(ids), 300, style=palette.muted, oneline=True))
        return out

    def _fact_line(self, ref: str, facts: dict[str, Fact], palette: Palette) -> Text:
        fact = facts.get(ref)
        if fact is None:
            return Text.assemble(Safe.text(ref, 60, oneline=True), ("  missing from this run\n", palette.muted))
        return Text.assemble(Safe.text(f"{ref}  {fact.kind} = {fact.value}", 300, oneline=True), "\n")

    def _models_text(self, finding: Finding, palette: Palette) -> Text:
        out = Text("What the models argued\n\n", style="bold")
        if not finding.llm_views:
            out.append("No model weighed in on this one.", style=palette.muted)
            return out
        for view in finding.llm_views:
            out.append_text(self._view_text(view, palette))
            out.append("\n")
        conf = finding.confidence
        if conf.llm_verbalized is not None:
            out.append(
                f"Stated confidence {conf.llm_verbalized:.2f}, uncalibrated: "
                "it is what the model said, not a measured rate.\n",
                style=palette.muted,
            )
        if conf.provider_agreement:
            agreeing = Safe.text(f"Providers agreeing {conf.provider_agreement}", 40, style=palette.muted, oneline=True)
            out.append_text(agreeing)
            out.append("\n")
        verification = finding.verification.value.lower().replace("_", " ")
        out.append(f"Verification {verification}", style=palette.muted)
        return out

    def _view_text(self, view: ProviderView, palette: Palette) -> Text:
        out = Safe.text(view.label, 60, style="bold", oneline=True)
        stance = view.stance.value.lower() if view.stance is not None else "silent"
        out.append(f"  {stance}", style=palette.text)
        if view.changed_from_blind:
            out.append("  changed after seeing the rules", style=palette.muted)
        if view.possible_sycophancy:
            out.append("  possible deference to the rules", style=f"bold {palette.accent}")
        out.append("\n")
        out.append_text(Safe.text(view.justification, style=f"italic {palette.text}"))
        if view.cited_fact_ids:
            out.append("\n")
            cites = "cites " + ", ".join(view.cited_fact_ids)
            out.append_text(Safe.text(cites, 300, style=palette.muted, oneline=True))
        out.append("\n")
        return out

    def _evidence_text(self, finding: Finding, palette: Palette) -> Text:
        out = Text("Evidence\n\n", style="bold")
        facts = self._facts()
        refs = list(dict.fromkeys([*finding.fact_refs, *finding.evidence_refs]))
        if not refs:
            out.append("This finding cites no evidence.", style=palette.muted)
            return out
        for ref in refs:
            fact = facts.get(ref)
            out.append_text(Safe.text(ref, 60, style="bold", oneline=True))
            if fact is None:
                out.append("  missing from this run\n\n", style=palette.muted)
                continue
            where = f"  {fact.kind}  {fact.subject}  from {fact.source}"
            out.append_text(Safe.text(where, 300, style=palette.muted, oneline=True))
            out.append("\n")
            out.append_text(Safe.text(f"{fact.value}\n", 1000))
            if fact.raw_span:
                out.append_text(Safe.text(f"{fact.raw_span}\n", 2000, style=palette.muted))
            out.append("\n")
        return out

    # ---- actions ----

    def action_evidence(self) -> None:
        self.evidence_open = not self.evidence_open
        self.query_one("#evidence", Static).display = self.evidence_open
        self.query_one("#cols", Horizontal).display = not self.evidence_open

    def action_hypotheses(self) -> None:
        self.show_hypotheses = not self.show_hypotheses
        self._rebuild(keep_cursor=False)

    def action_state_filter(self) -> None:
        order: list[ReconciliationState | None] = [None, *self.STATE_ORDER]
        self.state_filter = order[(order.index(self.state_filter) + 1) % len(order)]
        self._rebuild(keep_cursor=False)

    def action_text_filter(self) -> None:
        box = self.query_one("#ledger-filter", Input)
        box.add_class("-shown")
        box.focus()

    def action_close_filter(self) -> None:
        box = self.query_one("#ledger-filter", Input)
        if not box.has_class("-shown"):
            # Nothing to close here: let escape reach the app, where it cancels a run.
            raise SkipAction()
        box.remove_class("-shown")
        self.query_one("#ledger-table", DataTable).focus()

    def action_cursor_down(self) -> None:
        self.query_one("#ledger-table", DataTable).action_cursor_down()

    def action_cursor_up(self) -> None:
        self.query_one("#ledger-table", DataTable).action_cursor_up()

    def on_input_changed(self, event: Input.Changed) -> None:
        event.stop()
        self.text_filter = event.value.strip()
        self._rebuild(keep_cursor=False)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        box = self.query_one("#ledger-filter", Input)
        box.remove_class("-shown")
        self.query_one("#ledger-table", DataTable).focus()
