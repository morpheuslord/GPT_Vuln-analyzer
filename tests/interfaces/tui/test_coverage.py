"""The progress view's result says what each tool analysed once a run finishes."""

from textual.widgets import Input

from gva.core.evidence import Coverage, CoverageItem
from gva.interfaces.tui.app import GvaTuiApp
from tests.interfaces.tui.fakes import FakeBackend, FakeBus, make_result

ESC = "\x1b"


def dry_result():  # type: ignore[no-untyped-def]
    result = make_result(name="ingest")
    (report,) = result.reports
    coverage = Coverage(
        summary="Read 50 S3 objects (12.3 MB): 48,210 VPC flow records",
        items=[CoverageItem(label="objects read", value="50 of 312")],
        sample=["first line", f"password=hunter2 {ESC}[31m[bold]x[/bold]", "third", "fourth"],
        stored=False,
    )
    return result.model_copy(update={"reports": [report.model_copy(update={"coverage": coverage})]})


class Backend(FakeBackend):
    def __init__(self, show: bool = True, samples: int = 3, **kw):  # type: ignore[no-untyped-def]
        super().__init__(**kw)
        self.display = (show, samples)

    def coverage_display(self) -> tuple[bool, int]:
        return self.display


async def run(backend: FakeBackend) -> str:
    """Run the highlighted tool and return the progress view's result text."""
    app = GvaTuiApp(backend, bus_factory=FakeBus)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.pause()
        app.query_one("#fld0", Input).value = "example.com"
        await pilot.press("ctrl+r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        return app.progress.summary_plain


async def test_empty_dry_run_reads_no_findings_in_what_was_analysed() -> None:
    summary = await run(Backend(result=dry_result()))
    assert summary.startswith("Finished. 0 findings")
    assert "What was analysed" in summary
    assert "No findings in ingest on example.com: Read 50 S3 objects (12.3 MB): 48,210 VPC flow records" in summary
    assert "objects read: 50 of 312" in summary and "Dry run: nothing was stored" in summary
    assert "first line" in summary and "third" in summary and "fourth" not in summary
    assert "hunter2" not in summary and ESC not in summary and "[bold]x[/bold]" in summary


async def test_findings_and_a_report_without_coverage_get_the_fallback() -> None:
    summary = await run(Backend())
    assert "Finished. 5 findings" in summary
    assert "What was analysed (tls on example.com): 1 fact about example.com" in summary
    assert "No findings in" not in summary


async def test_settings_can_hide_the_block_and_the_samples() -> None:
    assert "What was analysed" not in await run(Backend(show=False, result=dry_result()))
    no_samples = await run(Backend(samples=0, result=dry_result()))
    assert "objects read" in no_samples and "first line" not in no_samples


def test_live_backend_reads_the_coverage_settings() -> None:
    from gva.interfaces.tui.backend import LiveBackend
    from gva.settings import Settings

    backend = LiveBackend(Settings(coverage={"show": False, "sample_lines": 1}), runner=object())  # type: ignore[arg-type]
    assert backend.coverage_display() == (False, 1)
