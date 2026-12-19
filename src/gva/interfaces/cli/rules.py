"""``gva rules``: see, check and fetch the rules ``gva ingest`` runs, and where they came from.

Every command writes what it did to the rules log (``<data dir>/rules/rules.log``). Commands
that fetch or change something also show each step on screen as it happens.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import httpx
import typer

from gva.errors import ConfigError, ExitCode, GVAError
from gva.interfaces.cli.console import Console
from gva.interfaces.cli.intel import fail
from gva.rules.audit import RulesLog
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import LOCAL_SOURCE, LoadResult, Provenance, RuleFormat
from gva.rules.sources import COMMIT_SHA, RuleSourceEntry, SourceIndex, SourceManager, UpdateReport
from gva.settings import Settings, load_settings

if TYPE_CHECKING:
    from gva.rules.catalogue import RuleCatalogue

__all__ = ["FirstRunPrompt", "RulesContext", "app", "build_context"]

app = typer.Typer(
    name="rules", help="List, check and download the detection rules.", no_args_is_help=True, rich_markup_mode=None
)
source_app = typer.Typer(name="source", help="Add, remove, enable or disable a rule source.", no_args_is_help=True)
app.add_typer(source_app, name="source")

QuietOption = Annotated[bool, typer.Option("--quiet", help="Only errors.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Machine-readable output.")]


class RulesContext:
    """Settings, the rules log and the screen that every ``gva rules`` command works with."""

    def __init__(
        self,
        settings: Settings,
        console: Console,
        verbose: bool = False,
        show_log: bool = True,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.console = console
        self.client = client
        self.log = RulesLog.default(settings)
        if show_log:
            self.log.attach(console.message, verbose)

    def manager(self) -> SourceManager:
        return SourceManager(self.settings, self.log, self.client)

    def catalogue(self, extra_dirs: list[Path] | None = None) -> RuleCatalogue:
        """Every rule that would run: the GVA pack, installed sources and the user's folders."""
        from gva.rules.catalogue import RuleCatalogue

        rules = self.settings.rules
        return RuleCatalogue.build(
            self.settings,
            self.log,
            extra_dirs=extra_dirs or [],
            disabled=rules.disabled_rules,
            overrides=rules.overrides,
        )

    def update(self, ids: list[str] | None, latest: bool, offline: bool) -> UpdateReport:
        """Fetch the sources (or re-index them offline) and print one line per source."""
        report = asyncio.run(self.manager().update(ids or None, latest=latest, offline=offline))
        for item in report.results:
            if item.ok:
                self.console.message(f"{item.id}: ok, {item.message}, commit {(item.commit or '')[:12]}")
            else:
                self.console.error(f"{item.id}: FAILED, {item.message}")
        return report


def build_context(
    quiet: bool = False, no_color: bool = False, verbose: bool = False, show_log: bool = True
) -> RulesContext:
    """The context the commands use. Tests monkeypatch this to point at a temporary data folder."""
    console = Console(no_color=no_color, quiet=quiet)
    return RulesContext(load_settings(), console, verbose=verbose, show_log=show_log and not quiet)


class FirstRunPrompt:
    """Asks once, on a terminal, whether to download the upstream rules when none are installed."""

    MARKER = ".prompted"
    # Roughly what SigmaHQ and OWASP CRS weigh together as archives.
    APPROX_MB = 35

    def __init__(self, context: RulesContext) -> None:
        self.context = context

    @property
    def marker(self) -> Path:
        return self.context.settings.rules.dir(self.context.settings) / self.MARKER

    @staticmethod
    def interactive() -> bool:
        """A person is at the keyboard: stdin and stdout are terminals and this is not a CI run."""
        return sys.stdin.isatty() and sys.stdout.isatty() and not os.environ.get("CI")

    def due(self, quiet: bool, no_prompt: bool) -> bool:
        if quiet or no_prompt or not self.context.settings.rules.prompt or not self.interactive():
            return False
        return not self.marker.exists() and not self.context.manager().installed()

    def offer(self, quiet: bool, no_prompt: bool) -> bool:
        """Ask if it is time to; on yes run the same update as ``gva rules update``. True when it downloaded."""
        if not self.due(quiet, no_prompt):
            return False
        log_path = self.context.log.path
        question = (
            f"No upstream rules installed. Download SigmaHQ and OWASP CRS rules now "
            f"(about {self.APPROX_MB} MB, logged to {log_path})?"
        )
        try:
            answer = typer.confirm(question, default=False)
        except typer.Abort:
            return False
        if not answer:
            self.marker.parent.mkdir(parents=True, exist_ok=True)
            self.marker.write_text("declined\n", encoding="utf-8")
            self.context.log.event("prompt", "first-run download declined, will not ask again")
            return False
        self.context.log.event("prompt", "first-run download accepted")
        self.context.update(None, latest=False, offline=False)
        return True


class RuleRow:
    """One line of ``RuleCatalogue.describe()``, read tolerantly so a missing key never breaks a listing."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data

    def _get(self, *names: str, default: Any = "") -> Any:
        for name in names:
            if self.data.get(name) not in (None, ""):
                return self.data[name]
        return default

    @property
    def id(self) -> str:
        return str(self._get("id", "rule_id"))

    @property
    def title(self) -> str:
        return str(self._get("title"))

    @property
    def level(self) -> str:
        return str(self._get("level", "severity")).lower()

    @property
    def source(self) -> str:
        return str(self._get("source", "source_id"))

    @property
    def format(self) -> str:
        return str(self._get("format"))

    @property
    def enabled(self) -> bool:
        return bool(self._get("enabled", default=True))

    @property
    def logsource(self) -> str:
        value = self._get("logsource")
        return json.dumps(value, sort_keys=True) if isinstance(value, dict) else str(value)

    def keeps(
        self,
        source: str | None,
        fmt: str | None,
        level: str | None,
        logsource: str | None,
        search: str | None,
        enabled: bool | None,
    ) -> bool:
        checks = (
            source is None or self.source == source,
            fmt is None or self.format == fmt,
            level is None or self.level == level.lower(),
            logsource is None or logsource.lower() in self.logsource.lower(),
            search is None or search.lower() in f"{self.id} {self.title}".lower(),
            enabled is None or self.enabled == enabled,
        )
        return all(checks)


# ---- update and read-only views -----------------------------------------------------------


@app.command("update")
def update_command(
    source: Annotated[list[str] | None, typer.Argument(help="Source ids (default: every enabled one).")] = None,
    latest: Annotated[bool, typer.Option("--latest", help="Take upstream's newest commit instead of the pin.")] = False,
    offline: Annotated[bool, typer.Option("--offline", help="Do not download; re-index what is installed.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Also list every skipped rule.")] = False,
    quiet: QuietOption = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Plain output.")] = False,
) -> None:
    """Download the pinned rule sources over https, unpack them safely and count what can run."""
    console = Console(no_color=no_color, quiet=quiet)
    try:
        context = build_context(quiet, no_color, verbose)
        editor = SourceEditor(context)
        for source_id in source or []:
            editor.known(source_id)
        report = context.update(source, latest, offline)
    except GVAError as exc:
        raise fail(console, exc) from exc
    if not report.all_ok:
        raise typer.Exit(int(ExitCode.RUNTIME))


@app.command("list")
def list_command(
    source: Annotated[str | None, typer.Option("--source", help="Only this source id.")] = None,
    fmt: Annotated[str | None, typer.Option("--format", help="Only this rule format.")] = None,
    level: Annotated[str | None, typer.Option("--level", help="Only this level.")] = None,
    logsource: Annotated[str | None, typer.Option("--logsource", help="Only log sources with this text.")] = None,
    search: Annotated[str | None, typer.Option("--search", help="Only ids and titles with this text.")] = None,
    enabled: Annotated[bool | None, typer.Option("--enabled/--disabled", help="Only rules that are on or off.")] = None,
    as_json: JsonOption = False,
) -> None:
    """List every rule that would run, with its source and level."""
    console = Console()
    try:
        context = build_context(show_log=False)
        rows = [RuleRow(item) for item in context.catalogue().describe()]
    except GVAError as exc:
        raise fail(console, exc) from exc
    kept = [row for row in rows if row.keeps(source, fmt, level, logsource, search, enabled)]
    context.log.event("list", f"listed {len(kept)} of {len(rows)} rules", shown=len(kept), total=len(rows))
    if as_json:
        typer.echo(json.dumps([row.data for row in kept], indent=2, default=str))
        return
    for row in kept:
        flag = "" if row.enabled else " (off)"
        console.message(f"{row.id:<40} {row.level:<8} {row.source:<10} {row.title}{flag}")
    console.message(f"{len(kept)} rules")


@app.command("show")
def show_command(
    rule_id: Annotated[str, typer.Argument(help="Full rule id, e.g. sigmahq:abc or GVA-ING-021.")],
    as_json: JsonOption = False,
) -> None:
    """Show one rule: where it came from, which file won, and what is changed for you."""
    console = Console()
    try:
        context = build_context(show_log=False)
        catalogue = context.catalogue()
        entry = catalogue.get(rule_id)
    except GVAError as exc:
        raise fail(console, exc) from exc
    if entry is None:
        context.log.event("show", f"no rule called '{rule_id[:80]}'", level="warning")
        console.error(f"error: no rule called '{rule_id}'. Try `gva rules list --search`.")
        raise typer.Exit(int(ExitCode.USAGE))
    spec = entry.spec
    why = [skip.reason for skip in catalogue.skipped if skip.rule_id == spec.id]
    overrides = context.settings.rules.overrides.get(spec.id, {})
    context.log.event("show", f"showed {spec.id}", rule=spec.id, file=entry.file)
    if as_json:
        data = {
            "id": spec.id,
            "origin": entry.origin,
            "file": entry.file,
            "replaced": entry.replaced,
            "runnable": entry.compiled is not None,
            "not_runnable_because": why,
            "overrides": overrides,
            "rule": spec.model_dump(mode="json"),
        }
        typer.echo(json.dumps(data, indent=2, default=str))
        return
    prov = spec.provenance
    lines = [
        f"{spec.id}: {spec.title}",
        f"level: {spec.level.name.lower()}   status: {spec.status}",
        f"author: {spec.author or 'unknown'}",
        f"source: {prov.source_name} ({prov.source_id}), licence {prov.license}, credit {prov.credit}",
        f"repo: {prov.repo or '-'}   commit: {prov.commit or '-'}",
        f"file: {entry.file} ({entry.origin})",
        f"replaces: {', '.join(entry.replaced) or 'nothing'}",
        f"log source: {spec.logsource.model_dump(exclude_none=True)}   field map: {spec.fieldmap or 'by log source'}",
        "runs: yes" if entry.compiled is not None else f"runs: no ({'; '.join(why) or 'not compiled'})",
        f"your overrides: {json.dumps(overrides) if overrides else 'none'}",
    ]
    if spec.description:
        lines.append(f"description: {spec.description}")
    for line in lines:
        console.message(line)


@app.command("check")
def check_command(
    paths: Annotated[list[Path], typer.Argument(help="Rule files or folders to validate.")],
    fmt: Annotated[RuleFormat | None, typer.Option("--format", help="Read everything as this format.")] = None,
    as_json: JsonOption = False,
) -> None:
    """Validate your own rule files with every loader and say what is wrong with each file."""
    console = Console()
    try:
        context = build_context(show_log=False)
        report = [PathCheck(path, fmt, context.log).run() for path in paths]
    except GVAError as exc:
        raise fail(console, exc) from exc
    problems = sum(len(item["problems"]) for check in report for item in check)
    if as_json:
        typer.echo(json.dumps(report, indent=2))
    else:
        for check in report:
            for item in check:
                state = "OK" if not item["problems"] else "PROBLEM"
                console.message(f"{state}: {item['file']} ({item['rules']} rules)")
                for reason in item["problems"]:
                    console.message(f"    {reason}")
    if problems:
        raise typer.Exit(int(ExitCode.FINDINGS))


class PathCheck:
    """Loads one file or folder with the shared loaders and sums up each file."""

    def __init__(self, path: Path, fmt: RuleFormat | None, log: RulesLog) -> None:
        self.path = path
        self.fmt = fmt
        self.log = log
        self.registry = LoaderRegistry()

    def run(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            raise ConfigError(f"{self.path}: no such file or folder")
        result = self._load()
        files: dict[str, dict[str, Any]] = {}
        for rule in result.rules:
            name = rule.provenance.path or self.path.name
            files.setdefault(name, {"file": name, "rules": 0, "problems": []})["rules"] += 1
        for skip in result.skipped:
            entry = files.setdefault(skip.where, {"file": skip.where, "rules": 0, "problems": []})
            entry["problems"].append(f"{skip.stage}: {skip.reason}")
        found = [files[name] for name in sorted(files)]
        bad = sum(len(item["problems"]) for item in found)
        message = f"checked {self.path}: {len(result.rules)} rules, {bad} problems"
        self.log.event("check", message, rules=len(result.rules), problems=bad)
        return found

    def _load(self) -> LoadResult:
        provenance = Provenance(
            source_id=LOCAL_SOURCE,
            source_name="Your rules",
            license="unspecified",
            credit="you",
            format=self.fmt or RuleFormat.NATIVE,
        )
        if self.path.is_dir():
            return self.registry.load_dir(self.path, provenance, self.fmt)
        loader = self.registry.for_format(self.fmt) if self.fmt else None
        if loader is None:
            head = self.path.read_text(encoding="utf-8", errors="replace")[:4096] if self.path.is_file() else ""
            loader = self.registry.for_path(self.path, head)
        if loader is None:
            result = LoadResult()
            result.skip(self.path.name, "parse", "no loader reads this kind of file")
            return result
        return loader.load_file(self.path, self.path.parent, provenance.model_copy(update={"format": loader.format}))


@app.command("credits")
def credits_command(as_json: JsonOption = False) -> None:
    """Who wrote the rules: every source with its credit, licence, repository and installed commit."""
    console = Console()
    try:
        context = build_context(show_log=False)
        rows = context.manager().credits()
    except GVAError as exc:
        raise fail(console, exc) from exc
    context.log.event("credits", f"showed credits for {len(rows)} sources", sources=len(rows))
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    for row in rows:
        console.message(f"{row['name']} ({row['id']}): {row['credit']}")
        console.message(f"    licence {row['license']} ({row['license_url']})")
        console.message(f"    {row['repo']}   commit: {row['commit'] or 'not installed'}")


@app.command("sources")
def sources_command(as_json: JsonOption = False) -> None:
    """Every known source: whether it is on and which commit is installed. Never uses the network."""
    console = Console()
    try:
        context = build_context(show_log=False)
        manager = context.manager()
        index, _ = asyncio.run(manager.load_index(offline=True))
        on = set(manager.enabled_ids(index))
        installed = {item.entry.id: item for item in manager.installed()}
    except GVAError as exc:
        raise fail(console, exc) from exc
    rows = [
        {
            "id": entry.id,
            "name": entry.name,
            "enabled": entry.id in on,
            "installed": entry.id in installed,
            "commit": installed[entry.id].commit if entry.id in installed else "",
            "license": entry.license,
            "repo": entry.repo,
        }
        for entry in index.sources
    ]
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    for row in rows:
        state = "on" if row["enabled"] else "off"
        have = str(row["commit"])[:12] or "not installed"
        console.message(f"{row['id']:<12} {state:<4} {have:<14} {row['license']:<12} {row['name']}")


@app.command("log")
def log_command(
    tail: Annotated[int, typer.Option("--tail", "-n", help="How many events to show.")] = 50,
    kind: Annotated[str | None, typer.Option("--kind", help="Only this kind (fetch, extract, index, ...).")] = None,
    source: Annotated[str | None, typer.Option("--source", help="Only this source id.")] = None,
    level: Annotated[str | None, typer.Option("--level", help="Only this level.")] = None,
    as_json: JsonOption = False,
) -> None:
    """Read the rules log: every fetch, skip, override and run the rule engine recorded."""
    console = Console()
    try:
        context = build_context(show_log=False)
    except GVAError as exc:
        raise fail(console, exc) from exc
    events = context.log.tail(tail, kind=kind, source=source, level=level)
    if as_json:
        typer.echo(json.dumps(events, indent=2))
        return
    for event in events:
        stamp, lvl, area = event.get("time", "")[:19], event.get("level", ""), event.get("kind", "")
        console.message(f"{stamp} {lvl:<7} {area:<8} {event.get('message', '')}")


# ---- source add, remove, enable, disable --------------------------------------------------


class SourceEditor:
    """Builds a user source from the command line and applies the changes to the stored list."""

    def __init__(self, context: RulesContext) -> None:
        self.context = context
        self.manager = context.manager()

    @staticmethod
    def default_id(repo: str) -> str:
        name = re.sub(r"[^a-z0-9_-]+", "-", repo.rstrip("/").rsplit("/", 1)[-1].lower()).strip("-")
        return (name or "mysource")[:32].ljust(2, "x")

    def add(
        self,
        repo: str,
        path: str,
        fmt: RuleFormat,
        ref: str | None,
        license_id: str,
        credit: str | None,
        source_id: str | None,
    ) -> RuleSourceEntry:
        by_sha = ref is not None and COMMIT_SHA.fullmatch(ref) is not None
        name = source_id or self.default_id(repo)
        data = {
            "id": name,
            "name": name,
            "repo": repo,
            "branch": "main" if by_sha or ref is None else ref,
            "ref": ref if by_sha else "0" * 40,
            "license": license_id,
            "license_url": repo,
            "credit": credit or f"{name} contributors",
            "homepage": repo,
            "enabled_by_default": True,
            "folders": [{"path": path, "format": fmt.value}],
        }
        # Checks the repo (https, github.com) before anything touches the network.
        entry = RuleSourceEntry.from_data(data, "source add")
        if not by_sha:
            entry = entry.model_copy(update={"ref": asyncio.run(self.manager.resolve(entry))})
        self.manager.add_user_source(entry)
        return entry

    def known(self, source_id: str) -> None:
        index: SourceIndex = asyncio.run(self.manager.load_index(offline=True))[0]
        if source_id not in {entry.id for entry in index.sources}:
            raise ConfigError(f"no source called '{source_id[:40]}'. See `gva rules sources`.")


@source_app.command("add")
def source_add_command(
    repo: Annotated[str, typer.Argument(help="https://github.com/<owner>/<repo>")],
    path: Annotated[str, typer.Option("--path", help="Folder inside the repository that holds the rules.")],
    fmt: Annotated[RuleFormat, typer.Option("--format", help="Rule format of that folder.")],
    ref: Annotated[str | None, typer.Option("--ref", help="Commit sha or branch (default: main).")] = None,
    license_id: Annotated[str, typer.Option("--license", help="SPDX licence of the rules.")] = "NOASSERTION",
    credit: Annotated[str | None, typer.Option("--credit", help="Who to credit on every hit.")] = None,
    source_id: Annotated[str | None, typer.Option("--id", help="Short id (default: the repository name).")] = None,
) -> None:
    """Add a rule source of your own (https GitHub repositories only)."""
    console = Console()
    try:
        entry = SourceEditor(build_context()).add(repo, path, fmt, ref, license_id, credit, source_id)
    except GVAError as exc:
        raise fail(console, exc) from exc
    console.message(f"added source '{entry.id}' at {entry.ref[:12]}; run `gva rules update {entry.id}` to download it")


@source_app.command("remove")
def source_remove_command(source_id: Annotated[str, typer.Argument(help="One of your own sources.")]) -> None:
    """Forget a source you added."""
    console = Console()
    try:
        SourceEditor(build_context()).manager.remove_user_source(source_id)
    except GVAError as exc:
        raise fail(console, exc) from exc
    console.message(f"removed source '{source_id}'")


@source_app.command("enable")
def source_enable_command(source_id: Annotated[str, typer.Argument(help="Source id.")]) -> None:
    """Switch a source on."""
    switch(source_id, True)


@source_app.command("disable")
def source_disable_command(source_id: Annotated[str, typer.Argument(help="Source id.")]) -> None:
    """Switch a source off."""
    switch(source_id, False)


def switch(source_id: str, on: bool) -> None:
    console = Console()
    try:
        editor = SourceEditor(build_context())
        editor.known(source_id)
        editor.manager.set_enabled(source_id, on)
    except GVAError as exc:
        raise fail(console, exc) from exc
    console.message(f"source '{source_id}' is now {'on' if on else 'off'}")
