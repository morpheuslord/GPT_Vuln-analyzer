"""The ledger: states, side-by-side statements, hypotheses, evidence, filters and hostile text."""

from textual.widgets import DataTable, Input

from gva.core.evidence import Fact
from gva.core.findings import ReconciliationState, Severity
from gva.interfaces.tui.app import GvaTuiApp
from gva.interfaces.tui.ledger import LedgerView
from tests.interfaces.tui.fakes import FakeBackend, FakeBus, all_state_findings, make_finding, make_result, make_view


async def open_ledger(app, pilot, result):
    app.ledger.load(result)
    await pilot.press("3")
    await pilot.pause()


def make_app(result=None):
    return GvaTuiApp(FakeBackend(result=result), bus_factory=FakeBus)


async def test_empty_state_before_any_run():
    app = make_app()
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("3")
        await pilot.pause()
        assert "No findings yet" in app.ledger.head_plain


async def test_all_states_render_glyph_and_word_sorted_by_severity():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        titles = [f.title for f in app.ledger.visible]
        assert titles[0] == "Agreed issue"  # critical first
        assert len(titles) == 5
        assert "Models found this" in titles and "Maybe an admin panel" not in titles
        seen = set()
        for index in range(len(app.ledger.visible)):
            app.ledger._show_statement(app.ledger.visible[index])
            seen.add(app.ledger.statement_head_plain.split("\n")[1].split("  ")[0])
        assert {"◆ agree", "■ rules only", "◪ rules disputed", "◇ models only, supported", "⚑ conflict"} == seen


async def test_both_columns_filled_for_agreeing_finding():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        assert "TLS-001" in app.ledger.rules_plain
        assert "rule confidence 0.90" in app.ledger.rules_plain
        assert "f1  proto = TLSv1.0" in app.ledger.rules_plain
        assert "model-A" in app.ledger.models_plain
        assert "uncalibrated" in app.ledger.models_plain
        assert "Providers agreeing 2/3" in app.ledger.models_plain


async def test_llm_only_finding_has_explicit_empty_rules_column():
    f = make_finding("Only models", ReconciliationState.LLM_ONLY_SUPPORTED, views=[make_view()])
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([f]))
        assert "No rule fired" in app.ledger.rules_plain


async def test_finding_without_model_views_says_so():
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([make_finding("Plain", ReconciliationState.DET_ONLY)]))
        assert "No model weighed in" in app.ledger.models_plain


async def test_conflict_and_sycophancy_are_flagged_for_review():
    view = make_view(possible_sycophancy=True, changed_from_blind=True)
    f = make_finding("Clash", ReconciliationState.CONFLICT, needs_review=True, views=[view])
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([f]))
        assert "needs review" in app.ledger.statement_head_plain
        assert "possible deference" in app.ledger.models_plain
        assert "changed after seeing the rules" in app.ledger.models_plain


async def test_hypotheses_only_under_toggle_and_never_counted_as_findings():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        assert "5 of 5" in app.ledger.head_plain
        await pilot.press("h")
        assert [f.title for f in app.ledger.visible] == ["Maybe an admin panel"]
        assert "Hypotheses, not findings" in app.ledger.head_plain
        await pilot.press("h")
        assert len(app.ledger.visible) == 5


async def test_state_filter_cycles_through_every_state_and_back():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        states = []
        for _ in range(len(ReconciliationState)):
            await pilot.press("d")
            states.append(app.ledger.state_filter)
        assert set(states) == set(ReconciliationState)
        await pilot.press("d")
        assert app.ledger.state_filter is None
        assert len(app.ledger.visible) == 5


async def test_text_filter_and_no_match_empty_state():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        await pilot.press("slash")
        box = app.query_one("#ledger-filter", Input)
        assert box.has_class("-shown")
        box.value = "disputed"
        await pilot.pause()
        assert [f.title for f in app.ledger.visible] == ["Disputed issue"]
        box.value = "zzz-nothing"
        await pilot.pause()
        assert app.ledger.visible == []
        assert "Nothing matches this filter" in app.ledger.head_plain
        assert "Select a finding" in app.ledger.statement_head_plain
        await pilot.press("escape")
        assert not box.has_class("-shown")


async def test_no_findings_in_run():
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([]))
        assert "No findings in this run." in app.ledger.head_plain


async def test_evidence_view_shows_facts_and_raw_span():
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([make_finding()]))
        await pilot.press("e")
        assert app.ledger.evidence_open
        assert "TLSv1.0" in app.ledger.evidence_plain
        assert "Protocol: TLSv1.0" in app.ledger.evidence_plain
        await pilot.press("e")
        assert not app.ledger.evidence_open


async def test_evidence_for_missing_fact_is_marked_not_a_crash():
    f = make_finding(fact_refs=["ghost"], evidence_refs=["span-9"])
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([f]))
        assert app.ledger.evidence_plain.count("missing from this run") == 2
        assert "missing from this run" in app.ledger.rules_plain


async def test_finding_with_no_evidence():
    f = make_finding(fact_refs=[])
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([f]))
        assert "cites no evidence" in app.ledger.evidence_plain


async def test_hostile_text_everywhere_is_literal_and_stripped():
    nasty = "[bold red]x[/]\x1b[2J\x1b]0;pwn\x07\u202e"
    fact = Fact(fact_id="f1", kind="[k]\x1b[31m", subject=nasty, value=nasty, source=nasty, raw_span=nasty * 3)
    f = make_finding(title=nasty, subject=nasty, summary=nasty, views=[make_view(label=nasty, justification=nasty)])
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result([f], facts=[fact]))
        await pilot.press("e")
        ledger = app.ledger
        shown = (ledger.head_plain, ledger.statement_head_plain, ledger.rules_plain, ledger.models_plain)
        for plain in (*shown, ledger.evidence_plain):
            assert "\x1b" not in plain and "\u202e" not in plain and "\x07" not in plain
            assert "pwn" not in plain
        assert "[bold red]x[/]" in app.ledger.statement_head_plain
        assert "[bold red]x[/]" in app.ledger.models_plain
        cell = app.query_one("#ledger-table", DataTable).get_row_at(0)[3]
        assert cell.plain.startswith("[bold red]x[/]")


async def test_thousands_of_findings_render():
    many = [
        make_finding(f"Finding {i}", ReconciliationState.DET_ONLY, Severity(i % 5), subject=f"h{i}.example.com")
        for i in range(5000)
    ]
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(many))
        assert len(app.ledger.visible) == 5000
        assert "5000 of 5000" in app.ledger.head_plain
        assert app.ledger.visible[0].severity == Severity.CRITICAL


async def test_keyboard_only_traversal():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        table = app.query_one("#ledger-table", DataTable)
        assert app.focused is table
        await pilot.press("j")
        assert table.cursor_row == 1
        await pilot.press("down", "k")
        assert table.cursor_row == 1
        await pilot.pause()
        assert app.ledger.statement_head_plain.startswith(app.ledger.visible[1].title)


async def test_theme_toggle_redraws_ledger_without_losing_selection():
    findings, hyps = all_state_findings()
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await open_ledger(app, pilot, make_result(findings, hyps))
        await pilot.press("j")
        await pilot.pause()
        await pilot.press("t")
        await pilot.pause()
        assert app.theme == "chalk"
        assert len(app.ledger.visible) == 5
        assert app.query_one("#ledger-table", DataTable).cursor_row == 1
        assert app.ledger.statement_head_plain.startswith(app.ledger.visible[1].title)


async def test_ledger_loads_after_a_real_run():
    app = make_app()
    async with app.run_test(size=(160, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        await pilot.press("3")
        await pilot.pause()
        assert isinstance(app.ledger, LedgerView)
        assert len(app.ledger.visible) == 5
