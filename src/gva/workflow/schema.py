"""The workflow file format (version 1).

A workflow is a list of tool steps joined by ``needs``. Values may contain ``${{ ... }}``
expressions: JMESPath over ``inputs``, ``steps.<id>.output``, ``item`` (inside ``for_each``)
and ``env`` (only the variable names listed in ``env``). Expressions are kept as plain strings
here; the engine resolves them at run time.

Example::

    version: 1
    name: external-attack-surface
    scope: ./scope.yaml
    llm: { mode: blind-reveal, providers: [claude, openai] }
    inputs:
      domain: example.com
    steps:
      - id: subs
        tool: subdomains
        with: { domain: "${{ inputs.domain }}" }
      - id: live
        tool: dns
        needs: [subs]
        for_each: "${{ steps.subs.output.hosts }}"
        with: { name: "${{ item }}" }
    report:
      formats: [sarif, markdown]
      fail_on: high
    state: ./.gva/state.db

Owned by workstream ``w9-workflow``. These models are the contract; loading from YAML
(``Workflow.from_yaml`` / ``from_file``) is implemented there.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from gva.core.findings import Severity
from gva.errors import ConfigError
from gva.scope import Scope
from gva.settings import LLMMode

# A workflow file is a few KiB; refuse anything absurd before parsing it.
MAX_WORKFLOW_BYTES = 1024 * 1024
# YAML aliases can make a small file expand into billions of values ("billion laughs"), and deep
# nesting can exhaust the stack. The parsed document must stay within these bounds.
MAX_DOCUMENT_NODES = 100_000
MAX_DOCUMENT_DEPTH = 64

# Step IDs are used as JMESPath identifiers (steps.<id>.output), so no hyphens or dots.
STEP_ID_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]*$"

ReportFormat = Literal["json", "sarif", "markdown", "html"]


class LLMConfig(BaseModel):
    """LLM settings for a whole workflow or one step.

    ``llm: off`` (which YAML reads as ``false``) is accepted as shorthand for
    ``{mode: off}``. Unset fields fall back to the workflow level, then to settings.
    """

    model_config = ConfigDict(extra="forbid")

    mode: LLMMode | None = None
    providers: list[str] | None = None
    batch_hosts: int | None = Field(default=None, ge=1)

    @model_validator(mode="before")
    @classmethod
    def _accept_off_shorthand(cls, value: Any) -> Any:
        # YAML 1.1 turns a bare `off` into False, so both spellings mean "no LLM stages".
        if value is False or (isinstance(value, str) and value.strip().lower() == "off"):
            return {"mode": LLMMode.OFF}
        if isinstance(value, str):
            return {"mode": value}
        return value


class Step(BaseModel):
    """One tool invocation in a workflow, possibly fanned out over a list.

    ``with`` holds the tool inputs (may contain expressions). ``for_each`` is an expression
    yielding a list, or a literal list; each item runs the tool once with ``item`` bound.
    ``when`` is an expression; a falsy result skips the step. ``timeout`` is in seconds per
    attempt. ``retries`` counts extra attempts after the first.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    id: str = Field(pattern=STEP_ID_PATTERN, max_length=64)
    tool: str = Field(min_length=1)
    with_: dict[str, Any] = Field(default_factory=dict, alias="with")
    needs: list[str] = Field(default_factory=list)
    for_each: str | list[Any] | None = None
    when: str | None = None
    retries: int = Field(default=0, ge=0, le=10)
    timeout: float | None = Field(default=None, gt=0)
    continue_on_error: bool = False
    llm: LLMConfig | None = None


class ReportSpec(BaseModel):
    """Which reports to write and what fails the run.

    ``diff_against`` is ``"last_run"`` (the previous run with the same workflow name), a
    specific run ID, or ``None`` for no diff. ``fail_on`` is a severity name; the run exits 1
    when any **new** finding in a gating state reaches it. ``CONFLICT`` findings gate only
    with ``fail_on_conflict``. ``md`` is accepted as a spelling of ``markdown``.
    """

    model_config = ConfigDict(extra="forbid")

    formats: list[ReportFormat] = ["json"]  # pydantic copies mutable defaults per instance
    out_dir: Path = Path("gva-report")
    diff_against: str | None = "last_run"
    fail_on: Severity | None = None
    fail_on_conflict: bool = False

    @field_validator("formats", mode="before")
    @classmethod
    def _md_means_markdown(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = [value]
        if isinstance(value, list):
            return ["markdown" if isinstance(item, str) and item.lower() == "md" else item for item in value]
        return value

    @field_validator("fail_on", mode="before")
    @classmethod
    def _severity_from_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            return Severity.parse(value)
        return value


class Workflow(BaseModel):
    """A whole workflow file.

    ``scope`` is a path to a scope file (relative to the workflow file) or an inline scope.
    ``inputs`` are defaults that run-time inputs override. ``env`` lists the environment
    variable names expressions may read. ``concurrency`` caps how many step invocations run
    at once. ``state`` is the findings/state database (default ``Settings.state_path``).
    """

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    scope: Path | Scope | None = None
    llm: LLMConfig = Field(default_factory=LLMConfig)
    inputs: dict[str, Any] = Field(default_factory=dict)
    env: list[str] = Field(default_factory=list)
    concurrency: int = Field(default=4, ge=1, le=64)
    # Optional per-tool caps (tool name -> simultaneous invocations), on top of ``concurrency``.
    tool_concurrency: dict[str, int] = Field(default_factory=dict)
    steps: list[Step] = Field(min_length=1)
    report: ReportSpec = Field(default_factory=ReportSpec)
    state: Path | None = None

    @field_validator("tool_concurrency")
    @classmethod
    def _caps_are_positive(cls, value: dict[str, int]) -> dict[str, int]:
        bad = sorted(name for name, cap in value.items() if cap < 1)
        if bad:
            raise ValueError(f"tool_concurrency must be at least 1 for: {bad}")
        return value

    @model_validator(mode="after")
    def _steps_refer_to_real_steps(self) -> Workflow:
        # Cycle detection belongs to the engine; here we only catch typos and duplicates.
        seen: set[str] = set()
        for step in self.steps:
            if step.id in seen:
                raise ValueError(f"step id {step.id!r} is used more than once")
            seen.add(step.id)
        for step in self.steps:
            for need in step.needs:
                if need == step.id:
                    raise ValueError(f"step {step.id!r} needs itself")
                if need not in seen:
                    raise ValueError(f"step {step.id!r} needs unknown step {need!r}")
        return self

    @classmethod
    def from_yaml(cls, text: str, base_dir: Path | None = None) -> Workflow:
        """Parse workflow YAML (``yaml.safe_load``) and validate it.

        The YAML is treated as hostile: it is size-checked, alias bombs and deep nesting are
        refused, and the paths it names (``scope``, ``state``, ``report.out_dir``) must be
        relative and stay below their base directory. A relative ``scope`` or ``state`` is
        resolved against ``base_dir``; ``out_dir`` stays relative to the working directory.
        Command-line flags and API options may still point anywhere the operator chooses.
        Invalid YAML or a schema error raises ``ConfigError`` naming the field.
        """
        if len(text) > MAX_WORKFLOW_BYTES:
            raise ConfigError(f"workflow is larger than {MAX_WORKFLOW_BYTES} bytes")
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConfigError(f"workflow is not valid YAML: {exc}") from exc
        except RecursionError:
            raise ConfigError("workflow YAML is nested too deeply") from None
        if not isinstance(data, dict):
            raise ConfigError("workflow must be a YAML mapping at the top level")
        cls.check_shape(data, "workflow")
        try:
            workflow = cls.model_validate(data)
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}"
                for err in exc.errors(include_input=False, include_url=False)
            )
            raise ConfigError(f"invalid workflow: {problems}") from None
        workflow._check_paths_stay_inside()
        if base_dir is not None:
            if isinstance(workflow.scope, Path):
                workflow.scope = base_dir / workflow.scope
            if workflow.state is not None:
                workflow.state = base_dir / workflow.state
        return workflow

    @staticmethod
    def check_shape(data: Any, what: str) -> None:
        """Refuse a parsed document that is too deep or expands into too many values.

        The walk is iterative and stops as soon as a limit is passed, so a YAML alias bomb is
        caught after at most ``MAX_DOCUMENT_NODES`` steps instead of being expanded.
        """
        stack: list[tuple[Any, int]] = [(data, 0)]
        seen = 0
        while stack:
            value, depth = stack.pop()
            seen += 1
            if seen > MAX_DOCUMENT_NODES:
                raise ConfigError(f"{what} has more than {MAX_DOCUMENT_NODES} values (YAML aliases expand too far?)")
            if depth > MAX_DOCUMENT_DEPTH:
                raise ConfigError(f"{what} is nested deeper than {MAX_DOCUMENT_DEPTH} levels")
            if isinstance(value, dict):
                stack.extend((item, depth + 1) for pair in value.items() for item in pair)
            elif isinstance(value, list | tuple | set):
                stack.extend((item, depth + 1) for item in value)

    def _check_paths_stay_inside(self) -> None:
        """Refuse absolute paths and ``..`` in paths read from YAML.

        A workflow posted to the API must not make the server read a file elsewhere (its error
        text would leak bits of it) or write reports and databases outside the working area.
        """
        named = {"scope": self.scope, "state": self.state, "report.out_dir": self.report.out_dir}
        for label, path in named.items():
            if not isinstance(path, Path):
                continue
            if path.is_absolute() or path.anchor or ".." in path.parts:
                raise ConfigError(
                    f"workflow {label} {str(path)[:200]!r} must be a relative path without '..'; "
                    "use the matching command-line flag for another location"
                )

    @classmethod
    def from_file(cls, path: Path) -> Workflow:
        """Read and parse a workflow file; paths inside it are relative to its directory."""
        try:
            if path.stat().st_size > MAX_WORKFLOW_BYTES:
                raise ConfigError(f"workflow file {path} is larger than {MAX_WORKFLOW_BYTES} bytes")
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"cannot read workflow file {path}: {exc}") from exc
        return cls.from_yaml(text, base_dir=path.resolve().parent)

