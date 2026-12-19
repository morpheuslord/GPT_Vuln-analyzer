/*
 * Wire types of the GVA REST API, mirroring the Pydantic models in
 * gva.interfaces.api.schemas (and RunEvent from gva.core.run).
 *
 * tests/interfaces/web/test_contract.py checks every interface and enum here against
 * contract.schema.json, which in turn must match the Python models. When the API models
 * change: regenerate the JSON with
 *   uv run python -m gva.interfaces.web.contract web/src/api/contract.schema.json
 * then update this file until that test passes.
 *
 * Optional (`?`) means the field has a default on the server, so it may be left out.
 */

export type Severity = 0 | 1 | 2 | 3 | 4;
export type ReconciliationState =
  | "AGREE"
  | "DET_ONLY"
  | "DET_DISPUTED"
  | "LLM_ONLY_SUPPORTED"
  | "LLM_ONLY_UNVERIFIED"
  | "CONFLICT";
export type Stance = "AGREE" | "DISPUTE" | "ADD" | "REFINE";
export type Origin = "DETERMINISTIC" | "LLM" | "BOTH";
export type VerificationStatus = "VERIFIED" | "REFUTED" | "UNVERIFIABLE" | "NOT_CHECKED";
export type SafetyTier = "passive" | "safe_active" | "intrusive";
export type LLMMode = "blind-reveal" | "seeded" | "off";
export type RunState = "queued" | "running" | "succeeded" | "failed";
export type DiffFilter = "new" | "unchanged" | "resolved";
export type RunKind = "tool" | "workflow";
export type EventKind =
  | "run_started"
  | "step_started"
  | "stage"
  | "progress"
  | "provider_done"
  | "finding"
  | "warning"
  | "error"
  | "run_finished";

export interface ErrorBody {
  code: string;
  detail: string;
}

export interface DetFinding {
  rule_id: string;
  rule_source: string;
  rule_version: string;
  title: string;
  description?: string;
  severity: Severity;
  subject: string;
  fact_refs: string[];
  rule_confidence: number;
  cwe?: string | null;
  cves?: string[];
  remediation?: string;
  attribution?: string;
}

export interface Confidence {
  rule: number | null;
  llm_verbalized: number | null;
  provider_agreement: string | null;
  self_consistency: number | null;
  calibrated?: number | null;
}

export interface ProviderView {
  label: string;
  blind_claimed: boolean;
  stance: Stance | null;
  changed_from_blind: boolean;
  justification: string;
  cited_fact_ids: string[];
  possible_sycophancy: boolean;
}

export interface Finding {
  fingerprint: string;
  tool: string;
  subject: string;
  title: string;
  severity: Severity;
  state: ReconciliationState;
  origin: Origin;
  rule_id: string | null;
  fact_refs: string[];
  evidence_refs: string[];
  det_finding: DetFinding | null;
  llm_views: ProviderView[];
  verification: VerificationStatus;
  confidence: Confidence;
  needs_review: boolean;
  summary: string;
  cwe: string | null;
  cves: string[];
}

export interface FindingSet {
  findings: Finding[];
}

export interface PortRange {
  start: number;
  end: number;
}

export interface ScopeRules {
  cidrs?: string[];
  domains?: string[];
  urls?: string[];
  ports?: PortRange[];
}

export interface SafetyPolicy {
  allow_intrusive?: boolean;
  allow_state_changing_api?: boolean;
  non_production?: boolean;
}

export interface Limits {
  requests_per_second?: number;
  max_hosts?: number;
}

export interface Scope {
  allow?: ScopeRules;
  deny?: ScopeRules;
  safety?: SafetyPolicy;
  limits?: Limits;
}

export interface ToolInfo {
  name: string;
  summary: string;
  tier: SafetyTier;
  status: string;
  extra?: string | null;
  llm_enabled?: boolean;
  consumes_findings?: boolean;
  input_schema?: Record<string, unknown>;
}

export interface RunOptions {
  providers?: string[] | null;
  llm_mode?: LLMMode | null;
  allow_intrusive?: boolean;
  mfa_token?: string | null;
}

export interface ScanRequest {
  providers?: string[] | null;
  llm_mode?: LLMMode | null;
  allow_intrusive?: boolean;
  mfa_token?: string | null;
  tool: string;
  inputs?: Record<string, unknown>;
  target?: string | null;
  /** Sent as written in the scope draft; the server parses port shorthand like "1-1024". */
  scope?: Scope | Record<string, unknown> | null;
  findings?: FindingSet | null;
  findings_run_id?: string | null;
}

export interface WorkflowRunRequest {
  providers?: string[] | null;
  llm_mode?: LLMMode | null;
  allow_intrusive?: boolean;
  mfa_token?: string | null;
  workflow?: string | null;
  workflow_path?: string | null;
  inputs?: Record<string, unknown>;
}

export interface RunAccepted {
  run_id: string;
  status_url: string;
  events_url: string;
  findings_url: string;
}

export interface CoverageItem {
  label: string;
  value: string;
}

export interface Coverage {
  summary?: string;
  items?: CoverageItem[];
  sample?: string[];
  empty_reason?: string | null;
  stored?: boolean;
}

export interface ReportCoverage {
  tool: string;
  subject: string;
  finding_count?: number;
  fallback?: boolean;
  coverage: Coverage;
}

export interface RunStatus {
  run_id: string;
  kind: RunKind;
  name: string;
  state: RunState;
  created: string;
  started?: string | null;
  finished?: string | null;
  finding_counts?: Partial<Record<ReconciliationState, number>>;
  hypothesis_count?: number;
  exit_code?: number | null;
  errors?: Record<string, string>;
  error?: ErrorBody | null;
  coverage?: ReportCoverage[];
}

export interface FindingsPage {
  run_id?: string | null;
  total: number;
  offset?: number;
  limit: number;
  next_offset?: number | null;
  diff?: DiffFilter | null;
  min_severity?: Severity | null;
  items?: Finding[];
  hypotheses?: Finding[];
}

export interface HealthStatus {
  status: "ok" | "degraded";
  version: string;
  auth_required: boolean;
  providers_usable?: string[];
  tools?: Record<string, string>;
  intel_age_days?: number | null;
  problems?: string[];
}

export interface RunEvent {
  run_id: string;
  kind: EventKind;
  step_id?: string | null;
  provider?: string | null;
  message?: string;
  data?: Record<string, unknown>;
  ts?: string;
}
