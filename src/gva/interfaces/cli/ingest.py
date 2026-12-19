"""``gva ingest``: triage logs from a folder or a cloud bucket, read-only.

Loaded through the ``gva.cli`` entry-point group. It reuses the ``gva scan`` machinery
(scope guard, findings database, report writers, exit codes); what it adds is typed options
for the ingest tool, progress lines while objects are read, and ``--print-policy``.

Secrets never go on the command line: ``--mfa-token`` may come from ``GVA_MFA_TOKEN`` (or the
flag, for scripts that already hold it), is kept as a ``SecretStr`` and is never printed.
Access keys are only ever typed at a masked prompt (``--static-keys``).
"""

from __future__ import annotations

import asyncio
import json
import sys
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import SecretStr, ValidationError

from gva.core.results import RunResult
from gva.core.run import EventBus
from gva.errors import ConfigError
from gva.interfaces.cli.app import ScanRun, _parse_severity, _split_providers, build_runner
from gva.interfaces.cli.console import Console
from gva.interfaces.cli.coverage import CoverageOption
from gva.interfaces.cli.progress import ProgressOption, VerboseOption
from gva.interfaces.cli.rules import FirstRunPrompt, RulesContext
from gva.report import get_writer
from gva.scope import Scope, ScopeGuard
from gva.settings import LLMMode, load_settings

__all__ = ["POLICIES", "IngestRun", "app"]

POLICIES = {
    "aws": "aws-ingest-readonly.json",
    "gcp": "gcp-ingest-role.yaml",
    "azure": "azure-ingest-role.json",
}

app = typer.Typer(
    name="ingest",
    help="Triage cloud and local logs (read-only): OCSF mapping, Sigma and stateful detections.",
    rich_markup_mode=None,
    invoke_without_command=True,
    no_args_is_help=True,
    # ``ingest`` is a group (so the entry point can mount it), but it takes a URI and options
    # like a plain command. A group stops reading options at its first positional argument and
    # treats the rest as a sub-command name, so ``gva ingest s3://b/ --since 24h`` would fail
    # with "No such command '--since'". Letting options follow the URI keeps them all ours.
    context_settings={"allow_interspersed_args": True},
)


class IngestRun(ScanRun):
    """One ``gva ingest`` invocation. Builds ``IngestInput`` directly, so no value is echoed back."""

    def __init__(self, console: Console, state: Path | None) -> None:
        super().__init__(console, "ingest", state)
        self.ingest_inputs: Any = None

    def prepare_ingest(
        self,
        options: dict[str, Any],
        scope: Path | None,
        formats: list[str],
        fail_on: str | None,
    ) -> None:
        """Check every option before anything is listed or read."""
        from gva.ingest.tool import IngestInput

        for fmt in formats:
            get_writer(fmt)
        if fail_on is not None:
            self.threshold = _parse_severity(fail_on)
        try:
            self.ingest_inputs = IngestInput(**{k: v for k, v in options.items() if v is not None})
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in error['loc']) or 'input'}: {error['msg']}"
                for error in exc.errors(include_input=False, include_url=False)
            )
            raise ConfigError(f"invalid ingest options: {problems}") from None
        chosen = Scope.from_file(scope) if scope is not None else Scope.passive_only()
        self.guard = ScopeGuard(chosen)

    def execute(self, llm_mode: LLMMode | None, providers: list[str] | None) -> RunResult:
        if self.guard is None or self.ingest_inputs is None:
            raise ConfigError("prepare_ingest() must run before execute()")
        bus = EventBus()
        runner = build_runner(self.settings)
        with self.printer.watch(bus):
            return asyncio.run(
                runner.run_tool(
                    self.tool_name,
                    self.ingest_inputs,
                    self.guard,
                    providers=providers,
                    llm_mode=llm_mode,
                    interactive=sys.stdin.isatty(),
                    events=bus,
                )
            )


def rules_text(settings: Any, rules_dirs: list[Path] | None = None) -> str:
    """Every rule the catalogue would run, with its source, level and (for the core rules) its options."""
    from gva.interfaces.cli.rules import RulesContext, RuleRow

    context = RulesContext(settings, Console(), show_log=False)
    lines = []
    for item in context.catalogue(rules_dirs).describe():
        row = RuleRow(item)
        flag = "" if row.enabled else " (off)"
        lines.append(f"{row.id:<40} {row.level:<8} {row.source:<10} {row.title}{flag}")
        options = item.get("options") or {}
        for name, value in options.items():
            if name not in ("enabled", "severity"):
                lines.append(f"{'':<42}{name} = {json.dumps(value)}")
    return "\n".join(lines) + "\n"


def triage_settings(settings: Any, disabled: list[str], options: list[str], formats: list[str]) -> Any:
    """Settings with this run's ``--disable-rule``, ``--rule-option`` and ``--format-map`` on top."""
    from gva.ingest.triage import check_settings, parse_rule_option

    if not (disabled or options or formats):
        return settings
    triage = settings.triage.model_copy(deep=True)
    triage.disabled_rules = [*triage.disabled_rules, *disabled]
    for text in options:
        rule, option, value = parse_rule_option(text)
        triage.rules.setdefault(rule, {})[option] = value
    for text in formats:
        glob, sep, name = text.rpartition("=")
        if not sep or not glob or not name:
            raise ConfigError(f"--format-map {text[:80]!r} is not GLOB=FORMAT")
        triage.format_overrides[glob] = name.strip()
    check_settings(triage.disabled_rules, triage.rules)
    return settings.model_copy(update={"triage": triage})


def policy_text(cloud: str) -> str:
    """The least-privilege policy template GVA needs on ``cloud`` (aws, gcp or azure)."""
    name = POLICIES.get(cloud.strip().lower())
    if name is None:
        raise ConfigError(f"--print-policy takes {', '.join(POLICIES)}, not {cloud!r}")
    return files("gva.data.policies").joinpath(name).read_text(encoding="utf-8")


@app.callback()
def ingest_command(
    uri: Annotated[
        str | None,
        typer.Argument(
            help="Folder or file, file://, s3://bucket/prefix, gs://bucket/prefix or az://account/container/prefix."
        ),
    ] = None,
    since: Annotated[str | None, typer.Option("--since", help="Only newer than this: 24h, 7d or an ISO time.")] = None,
    until: Annotated[str | None, typer.Option("--until", help="Only older than this: 24h, 7d or an ISO time.")] = None,
    cursor: Annotated[str | None, typer.Option("--cursor", help="Resume after this object key.")] = None,
    profile: Annotated[str | None, typer.Option("--profile", help="AWS profile name.")] = None,
    region: Annotated[str | None, typer.Option("--region", help="Cloud region.")] = None,
    role_arn: Annotated[str | None, typer.Option("--role-arn", help="AWS role to assume (read-only).")] = None,
    mfa_serial: Annotated[str | None, typer.Option("--mfa-serial", help="MFA device ARN for the role.")] = None,
    mfa_token: Annotated[
        str | None,
        typer.Option("--mfa-token", envvar="GVA_MFA_TOKEN", show_envvar=True, help="MFA code; prefer the env var."),
    ] = None,
    external_id: Annotated[str | None, typer.Option("--external-id", help="External ID for the role.")] = None,
    static_keys: Annotated[
        bool, typer.Option("--static-keys", help="Type an AWS access key pair at a masked prompt.")
    ] = False,
    follow_symlinks: Annotated[
        bool, typer.Option("--follow-symlinks", help="Follow symlinks that stay inside the folder.")
    ] = False,
    max_objects: Annotated[int | None, typer.Option("--max-objects", help="Read at most this many objects.")] = None,
    max_bytes: Annotated[str | None, typer.Option("--max-bytes", help="Read at most this much, e.g. 500MB.")] = None,
    rules_dir: Annotated[
        list[Path] | None,
        typer.Option("--rules-dir", "--sigma-dir", help="Folder of your own rules, any format; repeatable."),
    ] = None,
    no_prompt: Annotated[bool, typer.Option("--no-prompt", help="Never offer to download upstream rules.")] = False,
    spec_dir: Annotated[
        list[Path] | None, typer.Option("--spec-dir", help="Reviewed mapping specs folder; repeatable.")
    ] = None,
    log_format: Annotated[
        list[str] | None, typer.Option("--format", help="Force a log format (see docs); repeatable.")
    ] = None,
    no_automap: Annotated[
        bool, typer.Option("--no-automap", help="Never ask an LLM to map an unknown format.")
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Read, parse and run detections as usual, but store nothing and leave the cursor where it is.",
        ),
    ] = False,
    disable_rule: Annotated[
        list[str] | None,
        typer.Option("--disable-rule", help="Switch a detection rule off, e.g. GVA-ING-024; repeatable."),
    ] = None,
    rule_option: Annotated[
        list[str] | None,
        typer.Option("--rule-option", help="Set a rule option, e.g. GVA-ING-021.medium=30; repeatable."),
    ] = None,
    format_map: Annotated[
        list[str] | None,
        typer.Option("--format-map", help="Read objects whose key matches a glob as one format: '*.log=web_access'."),
    ] = None,
    list_rules: Annotated[
        bool, typer.Option("--list-rules", help="Print every detection rule with its options and exit.")
    ] = False,
    print_policy: Annotated[
        str | None, typer.Option("--print-policy", help="Print the read-only policy for aws, gcp or azure and exit.")
    ] = None,
    scope: Annotated[Path | None, typer.Option("--scope", help="Scope YAML file.")] = None,
    llm_mode: Annotated[LLMMode | None, typer.Option("--llm-mode", help="blind-reveal, seeded or off.")] = None,
    providers: Annotated[str | None, typer.Option("--providers", help="Comma-separated providers or 'all'.")] = None,
    output: Annotated[
        list[str] | None, typer.Option("--output", "-o", help="Report format (json, sarif, markdown/md, html).")
    ] = None,
    out_dir: Annotated[Path, typer.Option("--out-dir", help="Where reports are written.")] = Path("gva-report"),
    fail_on: Annotated[str | None, typer.Option("--fail-on", help="Exit 1 on new findings at or above this.")] = None,
    fail_on_conflict: Annotated[bool, typer.Option("--fail-on-conflict", help="CONFLICT findings also gate.")] = False,
    state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help="Plain output.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", help="Only errors.")] = False,
    progress: ProgressOption = None,
    verbose: VerboseOption = False,
    coverage: CoverageOption = None,
) -> None:
    """Read logs (never write), map them to OCSF, run detections and report findings.

    Exit codes match ``gva scan``: 0 no new findings at or above ``--fail-on``, 1 new ones,
    2 usage or credential problems, 3 runtime failures.
    """
    console = Console(no_color=no_color, quiet=quiet)
    if print_policy is not None:
        typer.echo(policy_text(print_policy), nl=False)
        raise typer.Exit(0)
    if list_rules:
        settings = triage_settings(load_settings(), disable_rule or [], rule_option or [], [])
        typer.echo(rules_text(settings, rules_dir), nl=False)
        raise typer.Exit(0)
    if uri is None:
        raise ConfigError("give a folder, file or bucket URI to read (or --print-policy aws|gcp|azure)")
    limits: dict[str, Any] = {}
    if max_objects is not None:
        limits["max_objects"] = max_objects
    if max_bytes is not None:
        limits["max_bytes"] = max_bytes
    options: dict[str, Any] = {
        "uri": uri,
        "since": since,
        "until": until,
        "cursor": cursor,
        "profile": profile,
        "region": region,
        "role_arn": role_arn,
        "mfa_serial": mfa_serial,
        "mfa_token": SecretStr(mfa_token) if mfa_token else None,
        "external_id": external_id,
        "static_keys": static_keys,
        "follow_symlinks": follow_symlinks,
        "limits": limits or None,
        "sigma_dirs": rules_dir or None,
        "spec_dirs": spec_dir or None,
        "formats": log_format or None,
        "automap": not no_automap,
        "dry_run": dry_run,
    }
    run = IngestRun(console, state)
    run.settings = triage_settings(run.settings, disable_rule or [], rule_option or [], format_map or [])
    FirstRunPrompt(RulesContext(run.settings, console)).offer(quiet, no_prompt)
    run.show_progress(progress, verbose, quiet, no_color)
    run.show_coverage(coverage, verbose, quiet)
    run.prepare_ingest(options, scope, output or [], fail_on)
    result = run.execute(llm_mode, _split_providers(providers))
    diff = run.record(result)
    run.report(result, diff, output or [], out_dir)
    raise typer.Exit(int(run.exit_code(result, diff, fail_on_conflict)))
