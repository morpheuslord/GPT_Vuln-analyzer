"""The CLI's ProgressPrinter: plain lines, live bars, settings precedence, sanitising and logging."""

from __future__ import annotations

import io
import logging
from collections.abc import Iterator
from typing import Any

import pytest

from gva.core.progress import ProgressReporter
from gva.core.run import EventBus, RunEvent
from gva.interfaces.cli.progress import ProgressPrinter, human_count
from gva.settings import ProgressMode, Settings, load_settings

ESC = "\x1b"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float) -> None:
        self.now += seconds


def event(kind: str, message: str = "", **kw: Any) -> RunEvent:
    return RunEvent(run_id="r1", kind=kind, message=message, **kw)  # type: ignore[arg-type]


def progress(
    task: str,
    current: int,
    total: int | None = None,
    *,
    unit: str = "",
    item: str | None = None,
    done: bool = False,
    message: str = "",
    **kw: Any,
) -> RunEvent:
    data = {"task": task, "current": current, "total": total, "unit": unit, "item": item, "done": done}
    return event("progress", message, data=data, **kw)


def plain(clock: FakeClock | None = None, **kw: Any) -> tuple[ProgressPrinter, io.StringIO]:
    stream = io.StringIO()
    kw.setdefault("timestamps", False)
    printer = ProgressPrinter(ProgressMode.PLAIN, stream=stream, clock=clock or FakeClock(), **kw)
    return printer, stream


def lines(stream: io.StringIO) -> list[str]:
    return stream.getvalue().splitlines()


# -- plain mode -------------------------------------------------------------------------


def test_plain_mode_prints_stages_progress_and_summary() -> None:
    clock = FakeClock()
    printer, stream = plain(clock, plain_interval=2.0)
    with printer:
        printer(event("run_started", "subdomains"))
        printer(event("stage", "resolving example.com", data={"stage": "D"}))
        printer(progress("hosts", 0, 10, unit="hosts"))
        clock.tick(0.5)
        printer(progress("hosts", 3, 10, unit="hosts", item="a.example.com"))  # within 2 s: skipped
        clock.tick(2.0)
        printer(progress("hosts", 6, 10, unit="hosts", item="b.example.com", message="probing"))
        printer(progress("hosts", 10, 10, unit="hosts", done=True))
        printer(event("warning", "c.example.com timed out"))
        printer(event("run_finished", "subdomains"))
    assert lines(stream) == [
        "started subdomains",
        "resolving example.com",
        "hosts: 0 hosts of 10 hosts (0%)",
        "hosts: 6 hosts of 10 hosts (60%) b.example.com probing",
        "hosts: done, 10 hosts",
        "warning: c.example.com timed out",
        "finished subdomains in 2.5s",
    ]
    assert ESC not in stream.getvalue()


def test_plain_mode_throttles_each_task_separately() -> None:
    clock = FakeClock()
    printer, stream = plain(clock, plain_interval=5.0)
    printer(progress("hosts", 1))
    printer(progress("pages", 1))
    printer(progress("hosts", 2))
    printer(progress("hosts", 1, step_id="s2"))  # same task name, another step: its own line
    clock.tick(5.0)
    printer(progress("hosts", 3))
    assert lines(stream) == ["hosts: 1", "pages: 1", "[s2] hosts: 1", "hosts: 3"]


def test_plain_mode_zero_interval_and_verbose_print_every_update() -> None:
    for kw in ({"plain_interval": 0.0}, {"verbose": True}):
        printer, stream = plain(**kw)
        for n in range(4):
            printer(progress("rows", n))
        assert len(lines(stream)) == 4


def test_plain_mode_stopped_task_and_unknown_total() -> None:
    printer, stream = plain()
    printer(progress("hosts", 4, 10, unit="hosts", done=True, message="stopped"))
    printer(progress("records", 42, unit="records", done=True))
    printer(progress("download", 3_400_000, unit="bytes"))
    assert lines(stream) == [
        "hosts: done, 4 hosts of 10 hosts (stopped)",
        "records: done, 42 records",
        "download: 3.2 MB",
    ]


def test_repeated_final_event_prints_once() -> None:
    printer, stream = plain()
    printer(progress("hosts", 3, 3, done=True))
    printer(progress("hosts", 3, 3, done=True))
    printer(progress("hosts", 3, 3, done=True, message="3 stored"))
    assert lines(stream) == ["hosts: done, 3", "hosts: done, 3 (3 stored)"]
    # A new round of the same task prints again.
    printer(progress("hosts", 0, 3))
    printer(progress("hosts", 3, 3, done=True))
    assert lines(stream)[-1] == "hosts: done, 3"


def test_timestamps_prefix_seconds_since_start() -> None:
    clock = FakeClock()
    printer, stream = plain(clock, timestamps=True)
    printer.start()
    clock.tick(1.25)
    printer(event("stage", "listing buckets"))
    assert lines(stream) == ["[    1.2s] listing buckets"]


def test_step_and_provider_are_named() -> None:
    printer, stream = plain()
    printer(event("step_started", "subdomains", step_id="recon"))
    printer(event("stage", "batch 2 of 5", step_id="recon", provider="openai"))
    printer(event("provider_done", "ok, 3 views", provider="openai", data={"ok": True}))
    printer(event("provider_done", "429", provider="claude", data={"ok": False}))
    printer(event("error", "collect failed", step_id="recon"))
    printer(event("run_finished", "child", step_id="recon"))  # a step finishing is not the run finishing
    printer(event("stage", ""))  # empty stages are skipped
    assert lines(stream) == [
        "step recon started (subdomains)",
        "[recon/openai] batch 2 of 5",
        "openai: ok, 3 views",
        "claude: 429",
        "error: [recon] collect failed",
    ]


# -- findings ---------------------------------------------------------------------------


FINDING = {"finding": {"severity": "high", "subject": "a.test"}}


@pytest.mark.parametrize(("kw", "shown"), [({}, False), ({"verbose": True}, True), ({"show_findings": True}, True)])
def test_findings_only_with_verbose_or_show_findings(kw: dict[str, bool], shown: bool) -> None:
    printer, stream = plain(**kw)
    printer(event("finding", "open port", data=FINDING))
    assert lines(stream) == (["finding HIGH a.test: open port"] if shown else [])


# -- sanitising -------------------------------------------------------------------------


HOSTILE = f"{ESC}[31mevil{ESC}[0m [bold]x[/bold] {ESC}]0;title{ESC}\\ bell\x07 cr\rlf\nend"


def test_plain_mode_strips_escapes_and_prints_markup_literally() -> None:
    printer, stream = plain(verbose=True)
    printer(event("stage", HOSTILE))
    printer(progress(HOSTILE, 1, 2, unit=f"{ESC}[1mhosts", item=HOSTILE, message=HOSTILE))
    printer(event("warning", HOSTILE, step_id=HOSTILE))
    printer(event("finding", HOSTILE, data={"finding": {"severity": HOSTILE, "subject": HOSTILE}}))
    out = stream.getvalue()
    assert ESC not in out
    assert "\x07" not in out
    assert "\r" not in out
    assert "evil" in out
    assert "[bold]x[/bold]" in out
    assert len(lines(stream)) == 4, out  # newlines inside a value never start a new line


def test_bar_mode_strips_escapes_from_bars_and_lines() -> None:
    stream = io.StringIO()
    printer = ProgressPrinter(ProgressMode.BAR, stream=stream, is_tty=True, no_color=True, timestamps=False)
    with printer:
        printer(event("stage", HOSTILE))
        printer(progress("hosts", 1, 3, unit=f"{ESC}[1mhosts", item=HOSTILE))
        printer._bars.refresh()  # type: ignore[union-attr]
        printer(progress("hosts", 3, 3, unit="hosts", item=HOSTILE, done=True))
    out = stream.getvalue()
    assert "[bold]x[/bold]" in out
    assert f"{ESC}[31m" not in out
    assert f"{ESC}]0;" not in out
    assert f"{ESC}[1mhosts" not in out
    assert "\x07" not in out


# -- bar mode ---------------------------------------------------------------------------


def test_bar_mode_draws_and_removes_finished_tasks() -> None:
    stream = io.StringIO()
    clock = FakeClock()
    printer = ProgressPrinter(ProgressMode.BAR, stream=stream, is_tty=True, clock=clock, timestamps=False)
    with printer:
        assert printer._bars is not None
        run_task = printer._run_task
        assert run_task is not None
        printer(event("run_started", "subdomains"))
        printer(event("stage", "resolving example.com"))
        assert printer._bars.tasks[0].description == "resolving example.com"
        printer(progress("hosts", 0, 4, unit="hosts", item="a.test"))
        printer(progress("bytes", 2048, unit="bytes"))
        assert set(printer._tasks) == {"//hosts", "//bytes"}
        printer._bars.refresh()
        printer(progress("hosts", 4, 4, unit="hosts", done=True))
        assert set(printer._tasks) == {"//bytes"}
        assert [t.id for t in printer._bars.tasks] == [run_task, printer._tasks["//bytes"]]
        printer(progress("hosts", 4, 4, unit="hosts", done=True))  # repeated final: nothing new
        assert set(printer._tasks) == {"//bytes"}
    assert printer._bars is None
    assert printer._tasks == {}
    out = stream.getvalue()
    assert "resolving example.com" in out
    assert out.count("hosts: done, 4 hosts") == 1
    assert "2.0 KB" in out


def test_bar_mode_on_non_terminal_stream_does_not_crash() -> None:
    stream = io.StringIO()
    printer = ProgressPrinter(ProgressMode.BAR, stream=stream, is_tty=False, timestamps=False)
    with printer:
        printer(progress("hosts", 1, 2))
        printer(progress("hosts", 2, 2, done=True))
    assert "hosts: done, 2" in stream.getvalue()


def test_bar_mode_verbose_prints_items() -> None:
    stream = io.StringIO()
    printer = ProgressPrinter(ProgressMode.BAR, stream=stream, is_tty=True, verbose=True, timestamps=False)
    with printer:
        printer(progress("hosts", 1, 2, item="a.test"))
    assert "hosts: a.test" in stream.getvalue()


def test_auto_mode_follows_the_terminal() -> None:
    assert ProgressPrinter(stream=io.StringIO(), is_tty=True).mode is ProgressMode.BAR
    assert ProgressPrinter(stream=io.StringIO(), is_tty=False).mode is ProgressMode.PLAIN
    assert ProgressPrinter(stream=io.StringIO()).mode is ProgressMode.PLAIN  # StringIO is not a tty


def test_no_color_reaches_the_console() -> None:
    printer = ProgressPrinter(ProgressMode.BAR, stream=io.StringIO(), is_tty=True, no_color=True)
    assert printer._console.no_color is True
    printer = ProgressPrinter(ProgressMode.BAR, stream=io.StringIO(), is_tty=True)
    assert printer._console.no_color is False
    assert ProgressPrinter(ProgressMode.PLAIN, stream=io.StringIO())._console.no_color is True


# -- off, quiet, stdout -----------------------------------------------------------------


def test_off_prints_nothing_and_does_not_subscribe() -> None:
    stream = io.StringIO()
    printer = ProgressPrinter(ProgressMode.OFF, stream=stream, verbose=True)
    bus = EventBus()
    with printer.watch(bus):
        assert bus._subscribers == []
        printer(event("stage", "x"))
        printer.line("y")
        logging.getLogger("gva.test").warning("z")
    assert stream.getvalue() == ""
    assert not any(type(h).__name__ == "_ConsoleLogHandler" for h in logging.getLogger("gva").handlers)


async def test_watch_subscribes_then_unsubscribes_and_never_writes_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    stream = io.StringIO()
    printer = ProgressPrinter(ProgressMode.PLAIN, stream=stream, timestamps=False)
    bus = EventBus()
    reporter = ProgressReporter(bus, "r1", min_interval=0.0)
    with printer.watch(bus):
        await reporter.stage("listing")
        async with reporter.task("objects", 2, "objects") as task:
            await task.advance(item="logs/a.json")
            await task.advance(item="logs/b.json")
    await reporter.stage("after")  # unsubscribed: not printed
    assert lines(stream) == [
        "listing",
        "objects: 0 objects of 2 objects (0%)",
        "objects: done, 2 objects",
    ]
    assert bus._subscribers == []
    assert capsys.readouterr().out == ""


def test_default_stream_is_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    printer = ProgressPrinter(ProgressMode.PLAIN, timestamps=False)
    printer(event("stage", "to stderr"))
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "to stderr" in captured.err


# -- settings precedence ----------------------------------------------------------------


def settings_with(**progress_conf: Any) -> Settings:
    return Settings(progress=progress_conf)  # type: ignore[arg-type]


def test_from_settings_flag_beats_settings_beats_auto() -> None:
    stream = io.StringIO()
    conf = settings_with(mode="plain", plain_interval=7.0, timestamps=False, show_findings=True)
    assert ProgressPrinter.from_settings(None, stream=stream).mode is ProgressMode.PLAIN  # auto, not a tty
    from_conf = ProgressPrinter.from_settings(conf, stream=stream)
    assert from_conf.mode is ProgressMode.PLAIN
    assert from_conf.plain_interval == 7.0
    assert from_conf.timestamps is False
    assert from_conf.show_findings is True
    assert ProgressPrinter.from_settings(conf, mode=ProgressMode.OFF, stream=stream).mode is ProgressMode.OFF
    assert ProgressPrinter.from_settings(conf, mode="OFF", stream=stream).mode is ProgressMode.OFF
    bar = ProgressPrinter.from_settings(settings_with(mode="bar"), stream=stream)
    assert bar.mode is ProgressMode.BAR


def test_from_settings_quiet_always_off() -> None:
    stream = io.StringIO()
    for mode in (None, ProgressMode.BAR, ProgressMode.PLAIN):
        printer = ProgressPrinter.from_settings(settings_with(mode="bar"), mode=mode, quiet=True, stream=stream)
        assert printer.mode is ProgressMode.OFF
        assert printer.enabled is False


def test_from_settings_verbose_from_flag_or_settings() -> None:
    stream = io.StringIO()
    assert ProgressPrinter.from_settings(None, verbose=True, stream=stream).verbose is True
    assert ProgressPrinter.from_settings(settings_with(verbose=True), stream=stream).verbose is True
    assert ProgressPrinter.from_settings(settings_with(), stream=stream).verbose is False
    assert ProgressPrinter.from_settings(settings_with(), verbose=True, stream=stream).show_findings is True


def test_env_progress_mode_is_picked_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GVA_PROGRESS__MODE", "off")
    monkeypatch.setenv("GVA_PROGRESS__PLAIN_INTERVAL", "0.5")
    settings = load_settings()
    assert settings.progress.mode is ProgressMode.OFF
    built = ProgressPrinter.from_settings(settings, stream=io.StringIO())
    assert built.mode is ProgressMode.OFF
    monkeypatch.setenv("GVA_PROGRESS__MODE", "plain")
    built = ProgressPrinter.from_settings(load_settings(), stream=io.StringIO())
    assert built.mode is ProgressMode.PLAIN
    assert built.plain_interval == 0.5


# -- verbose logging --------------------------------------------------------------------


def console_handlers() -> list[logging.Handler]:
    return [h for h in logging.getLogger("gva").handlers if type(h).__name__ == "_ConsoleLogHandler"]


@pytest.fixture
def gva_log() -> Iterator[logging.Logger]:
    log = logging.getLogger("gva")
    before = log.level
    log.setLevel(logging.WARNING)
    yield log
    log.setLevel(before)


def test_verbose_routes_gva_logs_and_cleans_up(gva_log: logging.Logger) -> None:
    for _ in range(2):  # a second command in the same process starts clean
        printer, stream = plain(verbose=True)
        with printer:
            assert len(console_handlers()) == 1
            assert gva_log.level == logging.INFO
            logging.getLogger("gva.tools.x").info("resolved %s", f"{ESC}[31mhost")
            logging.getLogger("other").warning("not ours")
        assert console_handlers() == []
        assert gva_log.level == logging.WARNING
        assert lines(stream) == ["info gva.tools.x: resolved host"]


def test_two_verbose_printers_do_not_double_print() -> None:
    first, first_stream = plain(verbose=True)
    second, second_stream = plain(verbose=True)
    with first, second:
        assert len(console_handlers()) == 1
        logging.getLogger("gva.x").warning("once")
    assert console_handlers() == []
    assert (first_stream.getvalue() + second_stream.getvalue()).count("once") == 1


def test_non_verbose_adds_no_log_handler() -> None:
    printer, _ = plain()
    with printer:
        assert console_handlers() == []


def test_human_count() -> None:
    assert human_count(512, "bytes") == "512 B"
    assert human_count(2048, "bytes") == "2.0 KB"
    assert human_count(3_400_000, "bytes") == "3.2 MB"
    assert human_count(5 * 1024**4, "bytes") == "5120.0 GB"
    assert human_count(12, "hosts") == "12 hosts"
    assert human_count(12, "") == "12"


# -- gva intel update -------------------------------------------------------------------


def test_intel_update_config_error_exits_usage(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from gva.errors import ConfigError
    from gva.interfaces.cli import intel as intel_cli

    def broken() -> Any:
        raise ConfigError("bad settings file")

    monkeypatch.setattr(intel_cli, "build_updater", broken)
    result = CliRunner().invoke(intel_cli.app, ["update", "--progress", "plain"])
    assert result.exit_code == 2
    assert "bad settings file" in result.stderr


@pytest.mark.parametrize(("flags", "shown"), [(["--progress", "plain"], True), (["--quiet"], False)])
def test_intel_update_progress_on_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, flags: list[str], shown: bool
) -> None:
    from typer.testing import CliRunner

    from gva.intel.updater import IntelUpdater, UpdateReport
    from gva.interfaces.cli import intel as intel_cli

    seen: dict[str, Any] = {}

    class StubUpdater(IntelUpdater):
        async def update(self, sources: Any = None, overrides: Any = None, **kw: Any) -> UpdateReport:
            events = kw["events"]
            seen["events"] = events
            reporter = ProgressReporter(events, "intel", min_interval=0.0)
            await reporter.stage("downloading kev")
            async with reporter.task("kev", 2048, "bytes") as task:
                await task.set(2048)
            return UpdateReport(results={})

    stub = StubUpdater(Settings(data_dir=tmp_path / "data"))
    monkeypatch.setattr(intel_cli, "build_updater", lambda: stub)
    result = CliRunner().invoke(intel_cli.app, ["update", *flags])
    assert result.exit_code == 0, result.output
    assert isinstance(seen["events"], EventBus)
    assert ("downloading kev" in result.stderr) is shown
    assert ("kev: done, 2.0 KB" in result.stderr) is shown
    assert "downloading" not in result.stdout
