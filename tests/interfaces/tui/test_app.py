"""Shell, launcher and progress, driven with Textual's Pilot against a scripted backend."""

import asyncio

import pytest
from textual.widgets import Checkbox, Input, OptionList, TabbedContent

from gva.core.run import RunEvent
from gva.interfaces.tui.app import GvaTuiApp
from gva.interfaces.tui.launch import LaunchView
from gva.interfaces.tui.models import ToolInfo
from gva.interfaces.tui.panels import HelpScreen
from tests.interfaces.tui.fakes import FakeBackend, FakeBus


def make_app(backend=None, **kw):
    return GvaTuiApp(backend or FakeBackend(), bus_factory=FakeBus, **kw)


async def finish(app, pilot):
    await app.workers.wait_for_complete()
    await pilot.pause()


async def fill_and_run(app, pilot, value="example.com"):
    app.query_one("#fld0", Input).value = value
    await pilot.press("ctrl+r")
    await finish(app, pilot)


@pytest.mark.parametrize(
    ("key", "pane"),
    [("1", "launch"), ("2", "progress"), ("3", "ledger"), ("4", "diff"), ("5", "scope"), ("6", "intel")],
)
async def test_number_keys_switch_views(key, pane):
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("3")
        await pilot.press(key)
        await pilot.pause()
        assert app.query_one(TabbedContent).active == pane


@pytest.mark.parametrize("size", [(60, 20), (200, 60), (40, 12)])
async def test_boots_at_awkward_sizes(size):
    app = make_app()
    async with app.run_test(size=size) as pilot:
        for key in "123456":
            await pilot.press(key)
        await pilot.pause()


async def test_theme_toggle_flips_and_back():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert app.theme == "harbour"
        await pilot.press("t")
        assert app.theme == "chalk"
        await pilot.press("t")
        assert app.theme == "harbour"


async def test_starts_in_light_theme_and_ignores_unknown_theme():
    app = make_app(theme_name="chalk")
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert app.theme == "chalk"
    app = make_app(theme_name="nonsense")
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert app.theme == "harbour"


async def test_help_opens_and_closes():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpScreen)


async def test_q_quits():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("q")
        await pilot.pause()
        assert app._exit


async def test_run_flow_end_to_end():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        assert backend.requests[-1].name == "tls"
        assert backend.requests[-1].inputs == {"host": "example.com"}
        assert app.query_one(TabbedContent).active == "progress"
        assert app.run_state.finished
        assert "model-A" in app.progress.grid_plain
        assert app.result is not None
        assert "Finished. 5 findings" in app.progress.summary_plain


async def test_grid_cells_change_as_events_arrive():
    gate = asyncio.Event()
    app = make_app(FakeBackend(gate=gate))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert "model-A" in app.progress.grid_plain
        assert any(line.startswith("stage") for line in app.progress.log_lines)
        gate.set()
        await finish(app, pilot)
        assert app.run_state.finished


async def test_required_field_blocks_run_with_inline_error():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert app.query_one(LaunchView).error_plain == "host is required."
        assert backend.requests == []
        assert app.query_one(TabbedContent).active == "launch"


async def test_unavailable_tool_cannot_launch():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#picker", OptionList).highlighted = 2
        await pilot.pause()
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert "cannot run" in app.query_one(LaunchView).error_plain
        assert "pcap" in app.query_one(LaunchView).error_plain
        assert backend.requests == []


async def test_intrusive_tool_needs_the_toggle():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#picker", OptionList).highlighted = 1
        await pilot.pause()
        app.query_one("#fld0", Input).value = "10.0.0.5"
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert "intrusive" in app.query_one(LaunchView).error_plain
        assert backend.requests == []
        app.query_one("#launch-intrusive", Checkbox).value = True
        await pilot.press("ctrl+r")
        await finish(app, pilot)
        assert backend.requests[-1].allow_intrusive is True


async def test_providers_scope_and_mode_reach_the_request():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#launch-providers", Input).value = " claude , ,openai "
        app.query_one("#launch-llm", Input).value = "off"
        app.query_one("#launch-scope", Input).value = "scope.yaml"
        await fill_and_run(app, pilot)
        request = backend.requests[-1]
        assert request.providers == ["claude", "openai"]
        assert request.llm_mode == "off"
        assert str(request.scope_path) == "scope.yaml"


async def test_hostile_tool_names_render_literally():
    hostile = ToolInfo(name="[bold red]x[/]\x1b[31m\u202e", summary="[link=http://evil]hi[/link]\x1b]0;pwn\x07")
    app = make_app(FakeBackend(tools=[hostile]))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        plain = app.query_one(LaunchView).description_plain
        assert "[bold red]x[/]" in plain
        assert "[link=http://evil]hi[/link]" in plain
        assert "\x1b" not in plain and "\u202e" not in plain and "pwn" not in plain


async def test_no_tools_shows_empty_state():
    app = make_app(FakeBackend(tools=[]))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert "Nothing to run" in app.query_one(LaunchView).description_plain
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert app.query_one(LaunchView).error_plain == "Pick a tool or workflow first."


async def test_backend_failure_is_shown_not_raised():
    app = make_app(FakeBackend(fail_with=RuntimeError("boom [red]")))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        assert "The run failed: boom [red]" in app.progress.summary_plain
        assert app.result is None


async def test_failure_without_message_names_the_exception():
    app = make_app(FakeBackend(fail_with=KeyError()))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        assert "failed" in app.progress.summary_plain


async def test_escape_cancels_a_running_run():
    backend = FakeBackend(gate=asyncio.Event())
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await pilot.pause()
        await pilot.press("escape")
        await finish(app, pilot)
        assert backend.cancelled
        assert app.progress.summary_plain == "Run cancelled."
        assert app.result is None


async def test_second_run_while_running_is_refused():
    backend = FakeBackend(gate=asyncio.Event())
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await pilot.pause()
        app.action_run()
        await pilot.pause()
        assert len(backend.requests) == 1
        backend.gate.set()
        await finish(app, pilot)


async def test_event_flood_stays_bounded_and_finishes():
    events = [RunEvent(run_id="x", kind="warning", message=f"w{i}") for i in range(3000)]
    app = make_app(FakeBackend(events=events))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await finish(app, pilot)
        assert app.result is not None
        assert len(app.run_state.notes) == 500
        assert app.run_state.dropped_notes == 2500


async def test_events_for_other_runs_do_not_touch_the_grid():
    stray = [RunEvent(run_id="someone-else", kind="stage", provider="ghost", data={"stage": "B"})]
    app = make_app(FakeBackend(events=stray))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        assert "ghost" not in app.progress.grid_plain


async def test_hostile_provider_and_message_in_events_are_literal():
    app = make_app(FakeBackend())
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        run_id = app.run_state.run_id
        hostile = RunEvent(
            run_id=run_id,
            kind="stage",
            provider="[bold]\x1b[31mevil\nrow",
            data={"stage": "B"},
            message="\x1b]0;x\x07[red]m[/]",
        )
        app._on_event(hostile)
        await pilot.pause()
        assert "\x1b" not in app.progress.grid_plain
        assert "[bold]evil row" in app.progress.grid_plain
        assert "[red]m[/]" in app.progress.log_lines[-1]
        assert "\n" not in app.progress.log_lines[-1]


async def test_progress_empty_state_before_any_run():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("2")
        await pilot.pause()
        assert "No run yet" in app.progress.title_plain
        assert "ctrl+r" in app.progress.summary_plain


async def test_palette_lists_every_gva_action_and_drops_the_foreign_theme_picker():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        titles = [command.title for command in app.get_system_commands(app.screen)]
        for title, _, _ in GvaTuiApp.PALETTE:
            assert title in titles
        assert "Theme" not in titles
        assert "Quit" in titles


@pytest.mark.parametrize(
    ("title", "check"),
    [
        ("Ledger view", lambda app: app.query_one(TabbedContent).active == "ledger"),
        ("Scope view", lambda app: app.query_one(TabbedContent).active == "scope"),
        ("Toggle theme", lambda app: app.theme == "chalk"),
        ("Help", lambda app: isinstance(app.screen, HelpScreen)),
        ("Toggle hypotheses", lambda app: app.ledger.show_hypotheses),
        ("Cycle state filter", lambda app: app.ledger.state_filter is not None),
        ("Show evidence", lambda app: app.ledger.evidence_open),
        ("Filter findings", lambda app: app.query_one("#ledger-filter", Input).has_class("-shown")),
        ("Reload intel", lambda app: app.query_one(TabbedContent).active == "intel"),
    ],
)
async def test_palette_entries_do_what_they_say(title, check):
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        command = next(c for c in app.get_system_commands(app.screen) if c.title == title)
        await command.callback()
        await pilot.pause()
        assert check(app)


async def test_palette_run_entry_starts_the_highlighted_tool():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        command = next(c for c in app.get_system_commands(app.screen) if c.title == "Run")
        await command.callback()
        await finish(app, pilot)
        assert backend.requests[-1].name == "tls"


async def test_palette_opens_from_ctrl_p():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("ctrl+p")
        await pilot.pause()
        assert type(app.screen).__name__ == "CommandPalette"


async def test_escape_on_the_ledger_still_cancels_a_run():
    backend = FakeBackend(gate=asyncio.Event())
    app = make_app(backend)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await pilot.pause()
        await pilot.press("3")
        await pilot.pause()
        assert app.focused is app.query_one("#ledger-table")
        await pilot.press("escape")
        await finish(app, pilot)
        assert backend.cancelled
        assert app.progress.summary_plain == "Run cancelled."


async def test_many_providers_are_capped_to_a_readable_grid():
    events = [RunEvent(run_id="x", kind="stage", provider=f"p{i}", data={"stage": "B"}) for i in range(100)]
    app = make_app(FakeBackend(events=events))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        assert len(app.run_state.rows) == app.run_state.MAX_ROWS
        assert "other providers" in app.progress.grid_plain


async def test_diff_failure_notice_is_literal_text():
    class Broken(FakeBackend):
        def diff(self, result):
            raise RuntimeError("[bold]locked\x1b[2J")

    app = make_app(Broken())
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        notices = [n.message for n in app._notifications]
        assert any("[bold]locked" in message and "\x1b" not in message for message in notices)


def progress_event(task, current, total=None, unit="hosts", done=False, item=None, **kw):
    data = {"task": task, "current": current, "total": total, "unit": unit, "item": item, "done": done}
    return RunEvent(run_id="x", kind="progress", data=data, **kw)


async def test_progress_events_draw_task_bars_without_flooding_the_log():
    gate = asyncio.Event()
    events = [
        RunEvent(run_id="x", kind="run_started"),
        RunEvent(run_id="x", kind="stage", message="tls: resolving example.com"),
        *(progress_event("hosts", n, 10, item=f"h{n}.example.com") for n in range(4)),
        progress_event("nvd", 3_400_000, None, unit="bytes"),
        progress_event("feeds", 2, 2, unit="feeds", done=True),
        RunEvent(run_id="x", kind="warning", message="h2.example.com timed out"),
    ]
    app = make_app(FakeBackend(events=events, gate=gate))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await pilot.pause()
        tasks = app.progress.tasks_plain
        assert "Now tls: resolving example.com" in tasks
        assert "hosts" in tasks and "3/10 hosts" in tasks and "30%" in tasks
        assert "3/10 hosts  h3.example.com" in tasks
        assert "nvd" in tasks and "3.2 MB" in tasks
        assert "1 task done: feeds 2 feeds" in tasks
        progress_lines = [line for line in app.progress.log_lines if line.startswith("progress")]
        assert progress_lines == ["progress                    feeds: done, 2 feeds"]
        assert any("tls: resolving example.com" in line for line in app.progress.log_lines)
        assert any(line.startswith("warning") and "timed out" in line for line in app.progress.log_lines)
        gate.set()
        await finish(app, pilot)
        # The run ended, so the open tasks fold into the summary and no spinner is left.
        assert "3 tasks done" in app.progress.tasks_plain
        assert "Now" not in app.progress.tasks_plain


async def test_hostile_task_names_and_items_are_literal():
    app = make_app(FakeBackend())
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await fill_and_run(app, pilot)
        run_id = app.run_state.run_id
        hostile = progress_event("[bold]\x1b[31mtask\n", 1, 2, item="\x1b]0;x\x07[red]item[/]").model_copy(
            update={"run_id": run_id}
        )
        app.run_state.finished = False
        app._on_event(hostile)
        await pilot.pause()
        assert "\x1b" not in app.progress.tasks_plain
        assert "[bold]task" in app.progress.tasks_plain
        assert "[red]item[/]" in app.progress.tasks_plain


async def test_task_list_is_hidden_before_any_task():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("2")
        await pilot.pause()
        assert app.progress.tasks_plain == ""
