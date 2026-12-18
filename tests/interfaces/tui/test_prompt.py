"""The masked MFA prompt: asked before a run that needs a code, and again after a run stops for one."""

import asyncio

from pydantic import SecretStr
from textual.widgets import Input, OptionList

from gva.core.run import RunEvent
from gva.errors import PromptRequired
from gva.interfaces.tui.app import GvaTuiApp
from gva.interfaces.tui.launch import LaunchView
from gva.interfaces.tui.models import FieldInfo, LaunchRequest, ToolInfo, WorkflowInfo
from gva.interfaces.tui.prompt import MfaPrompt
from tests.interfaces.tui.fakes import FakeBackend, FakeBus

CODE = "481516"


def cloud_tool(required: bool = True) -> ToolInfo:
    return ToolInfo(
        name="aws",
        summary="Read-only AWS inventory",
        tier="passive",
        fields=[
            FieldInfo(name="profile", required=True, primary=True),
            FieldInfo(name="mfa_token", required=required, secret=True),
        ],
    )


def make_app(backend: FakeBackend) -> GvaTuiApp:
    return GvaTuiApp(backend, bus_factory=FakeBus)


async def press_run(app, pilot, profile="audit"):
    await pilot.pause()
    app.query_one("#fld0", Input).value = profile
    await pilot.press("ctrl+r")
    await pilot.pause()


async def type_code(pilot, code=CODE):
    await pilot.press(*code)
    await pilot.press("enter")
    await pilot.pause()


def everything_visible(app) -> str:
    """Every piece of text the TUI keeps for display, plus the rendered screen."""
    launch = app.query_one(LaunchView)
    parts = [
        launch.error_plain,
        launch.description_plain,
        app.progress.title_plain,
        app.progress.summary_plain,
        app.progress.grid_plain,
        app.progress.tasks_plain,
        *app.progress.log_lines,
        app.export_screenshot(),
    ]
    return "\n".join(parts)


async def test_secret_field_gets_no_plain_input_and_a_note():
    app = make_app(FakeBackend(tools=[cloud_tool()]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        assert app.query("#fld0")
        assert not app.query("#fld1")
        labels = app.query_one(LaunchView).field_labels
        assert labels[0].startswith("profile (required)")
        assert "mfa_token (required)  asked for in a hidden prompt" in labels[1]


async def test_required_code_is_asked_masked_and_reaches_the_request_as_a_secret():
    backend = FakeBackend(tools=[cloud_tool()])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        assert isinstance(app.screen, MfaPrompt)
        box = app.screen.query_one("#mfa-code", Input)
        assert box.password is True
        assert app.focused is box
        await type_code(pilot)
        await app.workers.wait_for_complete()
        await pilot.pause()
        request = backend.requests[-1]
        assert isinstance(request.mfa_token, SecretStr)
        assert request.mfa_token.get_secret_value() == CODE
        assert "mfa_token" not in request.inputs
        assert CODE not in repr(request) and CODE not in str(request)
        assert "mfa_token" not in request.model_dump() and CODE not in request.model_dump_json()
        assert CODE not in everything_visible(app)
        assert app._active is None


async def test_number_keys_typed_into_the_prompt_do_not_switch_views():
    app = make_app(FakeBackend(tools=[cloud_tool()], gate=asyncio.Event()))
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        await pilot.press("3", "q", "t")
        assert isinstance(app.screen, MfaPrompt)
        assert app.theme == "harbour"
        app.screen.action_cancel()
        await pilot.pause()


async def test_escape_cancels_and_nothing_runs():
    backend = FakeBackend(tools=[cloud_tool()])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        await pilot.press(*"12")
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, MfaPrompt)
        assert backend.requests == []
        assert "cancelled" in app.query_one(LaunchView).error_plain
        assert "12" not in app.query_one(LaunchView).error_plain


async def test_required_code_cannot_be_empty():
    backend = FakeBackend(tools=[cloud_tool()])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        await pilot.press("space", "space", "enter")
        await pilot.pause()
        assert isinstance(app.screen, MfaPrompt)
        assert "Enter the code" in app.screen.error_plain
        assert backend.requests == []


async def test_optional_code_may_be_skipped():
    backend = FakeBackend(tools=[cloud_tool(required=False)])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        assert "leave it empty" in app.screen.message_plain
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert backend.requests[-1].mfa_token is None


async def test_tools_without_a_secret_field_are_not_prompted():
    backend = FakeBackend()
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert not isinstance(app.screen, MfaPrompt)
        assert backend.requests[-1].mfa_token is None


async def test_hostile_tool_name_in_prompt_is_literal():
    tool = cloud_tool().model_copy(update={"name": "[bold]aws\x1b]0;pwn\x07\u202e"})
    app = make_app(FakeBackend(tools=[tool]))
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        message = app.screen.message_plain
        assert "[bold]aws" in message
        assert "\x1b" not in message and "pwn" not in message and "\u202e" not in message


class PromptOnce(FakeBackend):
    """Stops the first run for a prompt, as a tool does when it needs a code nobody gave."""

    async def start(self, request, events, run_id):
        if not self.requests:
            self.requests.append(request)
            raise PromptRequired("Input needed ('MFA code: ') but this run is not interactive.")
        return await super().start(request, events, run_id)


async def test_run_that_stops_for_a_prompt_is_asked_again_with_the_code():
    backend = PromptOnce(tools=[cloud_tool(required=False)])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        await pilot.press("enter")  # skip the optional code the first time
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.pause()
        assert "not interactive" in app.progress.summary_plain
        assert isinstance(app.screen, MfaPrompt)
        assert "stopped because it needs an MFA code" in app.screen.message_plain
        await type_code(pilot)
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert len(backend.requests) == 2
        assert backend.requests[0].mfa_token is None
        assert backend.requests[1].mfa_token.get_secret_value() == CODE
        assert app.result is not None


async def test_prompt_failure_for_a_tool_that_cannot_take_a_code_is_not_asked_again():
    backend = PromptOnce()
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "not interactive" in app.progress.summary_plain
        assert not isinstance(app.screen, MfaPrompt)


async def test_a_code_the_tool_echoes_is_redacted_in_events_and_errors():
    events = [
        RunEvent(run_id="x", kind="run_started"),
        RunEvent(run_id="x", kind="warning", message=f"sts said {CODE} was used", provider=f"p-{CODE}"),
        RunEvent(
            run_id="x",
            kind="progress",
            data={"task": f"t-{CODE}", "current": 1, "total": 2, "unit": "", "item": f"i-{CODE}", "done": False},
        ),
    ]
    backend = FakeBackend(tools=[cloud_tool()], events=events, fail_with=RuntimeError(f"code {CODE} rejected"))
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await press_run(app, pilot)
        await type_code(pilot)
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert CODE not in everything_visible(app)
        assert "[redacted]" in app.progress.summary_plain
        assert any("[redacted]" in line for line in app.progress.log_lines)
        assert all(CODE not in message for _, message in app.run_state.notes)
        assert CODE not in app.progress.tasks_plain
        assert "t-[redacted]" in app.progress.tasks_plain


async def test_workflow_input_refuses_a_typed_mfa_code(tmp_path):
    flow = WorkflowInfo(name="nightly", path=tmp_path / "nightly.yaml")
    backend = FakeBackend(tools=[], workflows=[flow])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = f"domain=example.com, mfa_token={CODE}"
        await pilot.press("ctrl+r")
        await pilot.pause()
        error = app.query_one(LaunchView).error_plain
        assert "hidden prompt" in error and CODE not in error
        assert backend.requests == []


async def test_workflow_ignores_launcher_scope_fields_loudly(tmp_path):
    flow = WorkflowInfo(name="nightly", path=tmp_path / "nightly.yaml")
    backend = FakeBackend(tools=[], workflows=[flow])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one("#launch-scope", Input).value = "scope.yaml"
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert "workflow takes its scope" in app.query_one(LaunchView).error_plain
        assert backend.requests == []
        app.query_one("#launch-scope", Input).value = ""
        app.query_one("#fld0", Input).value = "domain=example.com"
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        assert backend.requests[-1].kind == "workflow"
        assert backend.requests[-1].inputs == {"domain": "example.com"}


async def test_workflow_that_stops_for_a_prompt_is_asked_again(tmp_path):
    flow = WorkflowInfo(name="nightly", path=tmp_path / "nightly.yaml")
    backend = PromptOnce(tools=[], workflows=[flow])
    app = make_app(backend)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one("#picker", OptionList).highlighted = 0
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.pause()
        assert isinstance(app.screen, MfaPrompt)
        await type_code(pilot)
        await app.workers.wait_for_complete()
        assert backend.requests[-1].kind == "workflow"
        assert backend.requests[-1].mfa_token.get_secret_value() == CODE


def test_request_redact_and_copy():
    request = LaunchRequest(kind="tool", name="aws")
    assert request.redact(f"x {CODE}") == f"x {CODE}"
    with_code = request.with_mfa(SecretStr(CODE))
    assert with_code.redact(f"x {CODE} y {CODE}") == "x [redacted] y [redacted]"
    assert request.mfa_token is None
    assert with_code.with_mfa(SecretStr("")).redact("anything") == "anything"
