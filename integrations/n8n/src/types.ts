// Wire types for the GVA REST API (contracts doc section 5, gva.interfaces.api.schemas).

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type RunState = 'queued' | 'running' | 'succeeded' | 'failed';
export type DiffFilter = 'new' | 'unchanged' | 'resolved';
export type LlmMode = 'blind-reveal' | 'seeded' | 'off';

export interface RunOptions {
	providers?: string[];
	llm_mode?: LlmMode;
	allow_intrusive?: boolean;
	mfa_token?: string;
}

export interface ScanRequest extends RunOptions {
	tool: string;
	inputs?: Record<string, unknown>;
	target?: string;
	scope?: Record<string, unknown>;
}

export interface WorkflowRequest extends RunOptions {
	/** Exactly one of workflow (YAML text) or workflow_path (a file on the server). */
	workflow?: string;
	workflow_path?: string;
	inputs?: Record<string, unknown>;
}

export interface RunRef {
	run_id: string;
	status_url: string;
	events_url: string;
	findings_url: string;
}

export interface Run {
	run_id: string;
	kind: 'tool' | 'workflow';
	name: string;
	state: RunState;
	created: string;
	started?: string | null;
	finished?: string | null;
	finding_counts: Record<string, number>;
	hypothesis_count: number;
	exit_code?: number | null;
	errors: Record<string, string>;
	error?: { code: string; detail: string } | null;
}

export interface Finding {
	fingerprint: string;
	tool: string;
	subject: string;
	severity: Severity;
	state: string;
	[key: string]: unknown;
}

export interface FindingsPage {
	run_id?: string | null;
	total: number;
	offset: number;
	limit: number;
	next_offset?: number | null;
	items: Finding[];
	hypotheses: Finding[];
}

export interface FindingQuery {
	min_severity?: Severity;
	state?: string;
	diff?: DiffFilter;
	include_hypotheses?: boolean;
	offset?: number;
	limit?: number;
}

export interface ToolInfo {
	name: string;
	summary: string;
	tier: string;
	status: string;
}
