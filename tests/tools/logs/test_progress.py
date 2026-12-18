"""Live progress from the logs tool: files, lines and records read, rules evaluated, problems warned."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from gva.tools.logs.inputs import LogsInput
from gva.tools.logs.tool import LogsTool
from tests.tools.progress_recorder import ProgressRecorder, null_ctx


async def collect(path: Path, **kw: object) -> tuple[ProgressRecorder, dict]:
    recorder = ProgressRecorder()
    raw = await LogsTool().collect(LogsInput(path=path, **kw), recorder.ctx())  # type: ignore[arg-type]
    return recorder, raw.data["scan"]


async def test_folder_counts_files_lines_records_and_templates(fx: Path, tmp_path: Path) -> None:
    for name in ("syslog3164.log", "mixed.log"):
        shutil.copy(fx / name, tmp_path / name)
    recorder, scan = await collect(tmp_path)
    stages = recorder.stages()
    assert stages[0] == f"logs: finding files in {tmp_path.name}"
    assert stages[1] == "logs: reading 2 files"
    assert stages[2] == f"logs: evaluating rules on {len(scan['templates'])} templates"
    assert "logs: grouping actions" in stages
    assert stages[-1] == f"logs: scoring {len(scan['groups'])} action groups from {scan['records']} records"
    files = recorder.final("files")
    assert files["current"] == files["total"] == 2 and files["unit"] == "files"
    assert {u["item"] for u in recorder.updates("files") if u["item"]} == {"mixed.log", "syslog3164.log"}
    lines, records = recorder.final("lines"), recorder.final("records")
    assert lines["current"] == scan["lines"] and lines["total"] is None
    assert records["current"] == scan["records"] > 0
    templates = recorder.final("templates")
    assert templates["current"] == templates["total"] == len(scan["templates"]) > 0
    labelled = sum(1 for t in scan["templates"] if t["category"])
    assert recorder.events_message("templates") == f"{labelled} labelled"


async def test_skipped_files_and_caps_become_warnings(fx: Path, tmp_path: Path) -> None:
    shutil.copy(fx / "syslog3164.log", tmp_path / "a.log")
    os.symlink(tmp_path / "a.log", tmp_path / "link.log")
    recorder, scan = await collect(tmp_path, max_lines=5)
    warnings = recorder.warnings()
    assert "logs: skipped symlinked file link.log" in warnings
    assert any(w.startswith("logs: max_lines (5) reached") for w in warnings)
    assert recorder.final("lines")["current"] == scan["lines"] == 5
    assert all(w.removeprefix("logs: ") in scan["warnings"] for w in warnings)


async def test_lines_never_shown(fx: Path) -> None:
    recorder, _ = await collect(fx / "hostile.log")
    text = (fx / "hostile.log").read_text(errors="replace")
    shown = recorder.text()
    assert not any(line.strip() and line.strip() in shown for line in text.splitlines() if len(line.strip()) > 12)


async def test_progress_does_not_change_the_scan(fx: Path) -> None:
    _, loud = await collect(fx / "syslog3164.log")
    raw = await LogsTool().collect(LogsInput(path=fx / "syslog3164.log"), null_ctx())  # type: ignore[arg-type]
    quiet = raw.data["scan"]
    loud.pop("as_of"), quiet.pop("as_of")
    assert loud == quiet
