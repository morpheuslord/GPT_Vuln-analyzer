import { GvaApiError, GvaTimeoutError } from './errors';
import type {
	Finding,
	FindingQuery,
	FindingsPage,
	Run,
	RunRef,
	ScanRequest,
	ToolInfo,
	WorkflowRequest,
} from './types';

const RUN_ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const MAX_ERROR_TEXT = 300;

/** What a sender hands back: the HTTP status and the body (parsed JSON, or raw text if it was not JSON). */
export interface HttpReply {
	status: number;
	body: unknown;
}

export interface HttpRequest {
	method: string;
	url: string;
	body?: unknown;
}

/**
 * How requests leave the client. Inside n8n this wraps httpRequestWithAuthentication so the
 * credential, proxy and TLS settings apply; `fetchSender` is the standalone version.
 */
export type HttpSender = (req: HttpRequest) => Promise<HttpReply>;

export interface GvaClientOptions {
	baseUrl: string;
	sender: HttpSender;
}

/** A sender on global fetch with a bearer token, for use outside n8n and in tests. */
export function fetchSender(token?: string, fetchImpl: typeof fetch = fetch): HttpSender {
	return async ({ method, url, body }) => {
		const headers: Record<string, string> = { Accept: 'application/json' };
		if (token) headers.Authorization = `Bearer ${token}`;
		if (body !== undefined) headers['Content-Type'] = 'application/json';
		const response = await fetchImpl(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
		const text = await response.text();
		let parsed: unknown = text;
		try {
			parsed = text ? JSON.parse(text) : undefined;
		} catch {
			// keep the raw text; the client reports it as non-JSON
		}
		return { status: response.status, body: parsed };
	};
}

export interface WaitOptions {
	intervalMs?: number;
	timeoutMs?: number;
}

/**
 * Small client for the GVA REST API. Every call goes through `request`, which adds the bearer
 * header and turns failures into GvaApiError without ever echoing the token.
 */
export class GvaClient {
	private readonly base: string;
	private readonly sender: HttpSender;

	constructor(opts: GvaClientOptions) {
		let url: URL;
		try {
			url = new URL(opts.baseUrl.trim());
		} catch {
			throw new GvaApiError('Base URL is not a valid URL', 0);
		}
		if (url.protocol !== 'http:' && url.protocol !== 'https:') {
			throw new GvaApiError('Base URL must use http or https', 0);
		}
		if (url.username || url.password) {
			throw new GvaApiError('Base URL must not contain credentials; use the API token field', 0);
		}
		this.base = `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
		this.sender = opts.sender;
	}

	health(): Promise<unknown> {
		return this.request('GET', '/health');
	}

	listTools(): Promise<ToolInfo[]> {
		return this.request('GET', '/tools');
	}

	startScan(req: ScanRequest): Promise<RunRef> {
		return this.request('POST', '/scans', req);
	}

	startWorkflow(req: WorkflowRequest): Promise<RunRef> {
		return this.request('POST', '/workflows/runs', req);
	}

	getRun(runId: string): Promise<Run> {
		return this.request('GET', `/runs/${this.runSegment(runId)}`);
	}

	async listFindings(runId: string, query: FindingQuery = {}): Promise<FindingsPage> {
		return this.request('GET', `/runs/${this.runSegment(runId)}/findings${this.queryString(query)}`);
	}

	/** Follow `next_offset` until the API says there are no more pages, up to `max` findings. */
	async listAllFindings(runId: string, query: FindingQuery = {}, max = 5000): Promise<Finding[]> {
		const out: Finding[] = [];
		let offset = query.offset ?? 0;
		while (out.length < max) {
			const page = await this.listFindings(runId, { ...query, offset });
			out.push(...page.items);
			if (page.next_offset == null || page.items.length === 0) break;
			offset = page.next_offset;
		}
		return out.slice(0, max);
	}

	/**
	 * Poll until the run has succeeded or failed. A failed run is returned, not thrown, so the
	 * caller decides what a failure means. Gives up with GvaTimeoutError at the deadline.
	 */
	async waitForRun(runId: string, opts: WaitOptions = {}): Promise<Run> {
		const interval = opts.intervalMs ?? 3000;
		const timeout = opts.timeoutMs ?? 30 * 60 * 1000;
		const deadline = Date.now() + timeout;
		for (;;) {
			const run = await this.getRun(runId);
			if (run.state === 'succeeded' || run.state === 'failed') return run;
			if (Date.now() >= deadline) throw new GvaTimeoutError(runId, timeout);
			await new Promise((resolve) => setTimeout(resolve, interval));
		}
	}

	private runSegment(runId: string): string {
		if (!RUN_ID.test(runId)) throw new GvaApiError('Run ID is empty or has invalid characters', 0);
		return encodeURIComponent(runId);
	}

	private queryString(query: FindingQuery): string {
		const params = new URLSearchParams();
		for (const [key, value] of Object.entries(query)) {
			if (value !== undefined && value !== '') params.set(key, String(value));
		}
		const text = params.toString();
		return text ? `?${text}` : '';
	}

	private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
		const label = `GVA API ${method} ${path.split('?')[0]}`;
		let reply: HttpReply;
		try {
			reply = await this.sender({ method, url: `${this.base}${path}`, body });
		} catch {
			// The underlying error can carry request details, so only the target is reported.
			throw new GvaApiError(`Could not reach the GVA API at ${this.base}`, 0);
		}

		const parsed = typeof reply.body === 'string' ? undefined : reply.body;
		if (reply.status < 200 || reply.status >= 300) {
			const err = (parsed ?? {}) as { code?: string; detail?: unknown };
			const detail = typeof err.detail === 'string' ? err.detail : `HTTP ${reply.status}`;
			throw new GvaApiError(`${label} failed (${reply.status}): ${detail.slice(0, MAX_ERROR_TEXT)}`, reply.status, err.code);
		}
		if (parsed === undefined || parsed === null) {
			throw new GvaApiError(`${label} returned a non-JSON body`, reply.status);
		}
		return parsed as T;
	}
}
