"""Request and response bodies for the REST API (``gva serve``).

The endpoint table, status codes and auth rules live in the contracts document; these models
are what goes over the wire. The web UI, the TUI's remote mode and the n8n node are all built
against them, so change them only together with those clients.

Secrets (``mfa_token``) are ``SecretStr``: they never appear in logs, ``repr`` or responses.

Owned by workstream ``w10-api-server``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from gva.core.evidence import Coverage
from gva.core.findings import Finding, FindingSet, ReconciliationState, Severity
from gva.scope import SafetyTier, Scope
from gva.settings import LLMMode

RunState = Literal["queued", "running", "succeeded", "failed"]
DiffFilter = Literal["new", "unchanged", "resolved"]


class ApiModel(BaseModel):
    """Base for every API body: unknown fields are refused so typos fail loudly."""

    model_config = ConfigDict(extra="forbid")


class ErrorBody(ApiModel):
    """Body of every 4xx/5xx response.

    ``code`` is stable and machine-readable: ``config_error``, ``scope_violation``,
    ``tool_unavailable``, ``prompt_required``, ``not_found``, ``unauthorized``,
    ``validation_error`` or ``internal_error``.
    """

    code: str
    detail: str


class ToolInfo(ApiModel):
    """One entry of ``GET /tools``. ``status`` is ``"ok"`` or the reason the tool cannot run."""

    name: str
    summary: str
    tier: SafetyTier
    status: str
    extra: str | None = None
    llm_enabled: bool = True
    consumes_findings: bool = False
    input_schema: dict[str, Any] = Field(default_factory=dict, description="JSON Schema of the tool's input model.")


class RunOptions(ApiModel):
    """Options shared by tool scans and workflow runs.

    ``providers`` and ``llm_mode`` default to the server's settings. ``mfa_token`` answers a
    cloud MFA prompt up front, since the API never prompts; a run that needs one and has none
    fails with ``prompt_required``.
    """

    providers: list[str] | None = None
    llm_mode: LLMMode | None = None
    allow_intrusive: bool = False
    mfa_token: SecretStr | None = None


class ScanRequest(RunOptions):
    """Body of ``POST /scans``: run one tool.

    ``inputs`` are validated against the tool's input model. ``target`` fills the tool's
    primary input, like ``--target``. Give either an inline ``scope`` or, for a single
    explicit target, none (an implicit one-target scope is built). Tools that consume
    findings take ``findings`` or ``findings_run_id`` (a recorded run).
    """

    tool: str = Field(min_length=1)
    inputs: dict[str, Any] = Field(default_factory=dict)
    target: str | None = None
    scope: Scope | None = None
    findings: FindingSet | None = None
    findings_run_id: str | None = None

    @model_validator(mode="after")
    def _one_findings_source(self) -> ScanRequest:
        if self.findings is not None and self.findings_run_id is not None:
            raise ValueError("give findings or findings_run_id, not both")
        return self


class WorkflowRunRequest(RunOptions):
    """Body of ``POST /workflows/runs``: run a workflow.

    Exactly one of ``workflow`` (the YAML text) or ``workflow_path`` (a file on the server)
    must be set. ``inputs`` override the workflow's default inputs.
    """

    workflow: str | None = Field(default=None, min_length=1)
    workflow_path: str | None = Field(default=None, min_length=1)
    inputs: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _exactly_one_workflow(self) -> WorkflowRunRequest:
        if (self.workflow is None) == (self.workflow_path is None):
            raise ValueError("give exactly one of workflow (YAML text) or workflow_path")
        return self


class RunAccepted(ApiModel):
    """202 response to ``POST /scans`` and ``POST /workflows/runs``: where to follow the run."""

    run_id: str
    status_url: str
    events_url: str
    findings_url: str


class ReportCoverage(ApiModel):
    """What one tool analysed in a run (one per deterministic report).

    ``coverage`` is the tool's own record, or one built from its report when ``fallback`` is
    true. All text is cleaned and secrets in ``coverage.sample`` are masked; the number of
    sample lines follows ``[settings.coverage].sample_lines``. ``finding_count`` counts the
    tool's rule findings. ``coverage.stored`` is false for a dry run that kept nothing.
    """

    tool: str
    subject: str
    finding_count: int = Field(default=0, ge=0)
    fallback: bool = False
    coverage: Coverage


class RunStatus(ApiModel):
    """Body of ``GET /runs/{id}``.

    ``finding_counts`` counts findings per reconciliation state; ``hypothesis_count`` counts
    hypotheses separately. ``exit_code`` follows the CLI codes once the run has finished.
    ``errors`` maps provider or step ID to its error message. ``coverage`` says what each
    tool analysed, once the run has finished.
    """

    run_id: str
    kind: Literal["tool", "workflow"]
    name: str
    state: RunState
    created: datetime
    started: datetime | None = None
    finished: datetime | None = None
    finding_counts: dict[ReconciliationState, int] = Field(default_factory=dict)
    hypothesis_count: int = 0
    exit_code: int | None = None
    errors: dict[str, str] = Field(default_factory=dict)
    error: ErrorBody | None = None
    coverage: list[ReportCoverage] = Field(default_factory=list)


class FindingsPage(ApiModel):
    """Body of ``GET /runs/{id}/findings`` and ``GET /findings``: one page of findings.

    ``diff`` echoes the diff filter that was applied, if any. ``hypotheses`` is filled only
    when the request asked for them. ``next_offset`` is None on the last page.
    """

    run_id: str | None = None
    total: int = Field(ge=0)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=500)
    next_offset: int | None = None
    diff: DiffFilter | None = None
    min_severity: Severity | None = None
    items: list[Finding] = Field(default_factory=list)
    hypotheses: list[Finding] = Field(default_factory=list)


class HealthStatus(ApiModel):
    """Body of ``GET /health``. ``degraded`` means the server runs but something needs attention
    (no usable provider, stale intel, broken tool entry points); ``problems`` says what.

    When a token is configured and the caller sent none, only ``status``, ``version`` and
    ``auth_required`` are filled, so container health checks work without leaking details.
    """

    status: Literal["ok", "degraded"]
    version: str
    auth_required: bool
    providers_usable: list[str] = Field(default_factory=list)
    tools: dict[str, str] = Field(default_factory=dict)
    intel_age_days: float | None = None
    problems: list[str] = Field(default_factory=list)
