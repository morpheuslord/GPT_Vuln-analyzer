"""Diff, scope and intel views."""

from pathlib import Path

import pytest
from textual.widgets import Input

from gva.core.results import Diff
from gva.interfaces.tui.app import GvaTuiApp
from gva.interfaces.tui.models import ScopeVerdict, SnapshotAge
from gva.interfaces.tui.panels import DiffView, IntelView, ScopeView
from tests.interfaces.tui.fakes import FakeBackend, FakeBus, all_state_findings, make_finding, make_result


def make_app(**kw):
    return GvaTuiApp(FakeBackend(**kw), bus_factory=FakeBus)


async def run_once(app, pilot):
    await pilot.pause()
    app.query_one("#fld0", Input).value = "example.com"
    await pilot.press("ctrl+r")
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_diff_empty_state():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("4")
        await pilot.pause()
        assert "No comparison yet" in app.query_one(DiffView).plain


async def test_first_run_everything_is_new():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await run_once(app, pilot)
        plain = app.query_one(DiffView).plain
        assert "New (5)" in plain and "Unchanged (0)" in plain and "Resolved (0)" in plain
        assert "Maybe an admin panel" not in plain


async def test_resolved_and_unchanged_sections():
    findings, _ = all_state_findings()
    diff = Diff(new=[], unchanged=findings[:2], resolved=[make_finding("Gone now")])
    app = make_app(diff=diff)
    async with app.run_test(size=(120, 40)) as pilot:
        await run_once(app, pilot)
        plain = app.query_one(DiffView).plain
        assert "Unchanged (2)" in plain and "Resolved (1)" in plain and "Gone now" in plain


async def test_diff_with_no_findings_and_hostile_titles_and_cap():
    many = [make_finding(f"[red]t{i}[/]\x1b[31m", subject=f"s{i}") for i in range(DiffView.MAX_ROWS + 5)]
    app = make_app(diff=Diff(new=many, unchanged=[], resolved=[]), result=make_result(many))
    async with app.run_test(size=(120, 40)) as pilot:
        await run_once(app, pilot)
        plain = app.query_one(DiffView).plain
        assert "[red]t0[/]" in plain and "\x1b" not in plain
        assert "and 5 more" in plain
    app = make_app(diff=Diff(new=[], unchanged=[], resolved=[]), result=make_result([]))
    async with app.run_test(size=(120, 40)) as pilot:
        await run_once(app, pilot)
        assert "No findings in either run." in app.query_one(DiffView).plain


async def test_diff_failure_does_not_break_the_run():
    class Broken(FakeBackend):
        def diff(self, result):
            raise RuntimeError("db locked")

    app = GvaTuiApp(Broken(), bus_factory=FakeBus)
    async with app.run_test(size=(120, 40)) as pilot:
        await run_once(app, pilot)
        assert app.result is not None and app.diff is None
        assert "No comparison yet" in app.query_one(DiffView).plain


async def check_scope(app, pilot, target, scope=""):
    app.query_one("#scope-target", Input).value = target
    app.query_one("#scope-file", Input).value = scope
    app.query_one("#scope-target", Input).focus()
    await pilot.press("enter")
    await pilot.pause()
    return app.query_one(ScopeView).plain


async def test_scope_allow_deny_empty():
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("5")
        await pilot.pause()
        assert "Type a target" in app.query_one(ScopeView).plain
        assert (await check_scope(app, pilot, "a.example.com")).startswith("In scope")
        assert (await check_scope(app, pilot, "evil.test")).startswith("Out of scope")
        assert "Enter a target" in await check_scope(app, pilot, "   ")


async def test_scope_garbage_target_and_hostile_echo():
    def scope(target, path):
        return ScopeVerdict(target=target, allowed=False, detail="refused [x]\x1b[31m")

    app = make_app(scope=scope)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("5")
        plain = await check_scope(app, pilot, "[bold]\x1b[2J\u202e;rm -rf /")
        assert "\x1b" not in plain and "[bold]" in plain and "refused [x]" in plain


async def test_scope_backend_error_and_missing_scope_file_shown_inline(tmp_path: Path):
    def scope(target, path):
        raise FileNotFoundError(f"no such file: {path}")

    app = make_app(scope=scope)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("5")
        plain = await check_scope(app, pilot, "example.com", str(tmp_path / "nope.yaml"))
        assert plain.startswith("Could not check the scope")


async def test_scope_passes_path_to_backend():
    seen = []

    def scope(target, path):
        seen.append(path)
        return ScopeVerdict(target=target, allowed=True)

    app = make_app(scope=scope)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("5")
        await check_scope(app, pilot, "example.com", "scope.yaml")
        await check_scope(app, pilot, "example.com", "")
    assert seen == [Path("scope.yaml"), None]


@pytest.mark.parametrize(
    ("snapshots", "expected"),
    [
        ([SnapshotAge(name="Oldest snapshot", age_days=1.5)], "1.5 days  fresh"),
        ([SnapshotAge(name="Oldest snapshot", age_days=9.25, stale=True)], "▲ stale"),
        ([], "No snapshots yet"),
        ([SnapshotAge(name="x", age_days=None)], "gva intel update"),
        (OSError("intel.db is corrupt [x]"), "Could not read the intel store: intel.db is corrupt [x]"),
    ],
)
async def test_intel_states(snapshots, expected):
    app = make_app(intel=snapshots)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("6")
        await pilot.pause()
        assert expected in app.query_one(IntelView).plain


async def test_intel_reload_key_picks_up_changes():
    backend = FakeBackend(intel=[SnapshotAge(name="s", age_days=1.0)])
    app = GvaTuiApp(backend, bus_factory=FakeBus)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("6")
        await pilot.pause()
        backend._intel = [SnapshotAge(name="s", age_days=10.0, stale=True)]
        await pilot.press("r")
        assert "stale" in app.query_one(IntelView).plain
