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

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gva.core.findings import Severity
from gva.scope import Scope
from gva.settings import LLMMode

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
    steps: list[Step] = Field(min_length=1)
    report: ReportSpec = Field(default_factory=ReportSpec)
    state: Path | None = None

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

        A relative ``scope`` or ``state`` path is resolved against ``base_dir``. Invalid
        YAML or a schema error raises ``ConfigError`` naming the field.
        """
        raise NotImplementedError("w9-workflow")

    @classmethod
    def from_file(cls, path: Path) -> Workflow:
        """Read and parse a workflow file; paths inside it are relative to its directory."""
        raise NotImplementedError("w9-workflow")
