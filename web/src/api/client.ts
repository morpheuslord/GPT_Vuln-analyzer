import type {
  DiffFilter,
  Finding,
  FindingsPage,
  HealthStatus,
  ReconciliationState,
  RunAccepted,
  RunKind,
  RunState,
  RunStatus,
  ScanRequest,
  Severity,
  ToolInfo,
  WorkflowRunRequest,
} from "./contract";
import { ApiError } from "./errors";
import { TokenStore } from "./token";

export interface ClientOptions {
  /** Origin of the GVA server. Defaults to the page's own origin (the SPA is served by it). */
  baseUrl?: string;
  tokens: TokenStore;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export interface RunsQuery {
  state?: RunState;
  kind?: RunKind;
  offset?: number;
  limit?: number;
}

export interface FindingsQuery {
  offset?: number;
  limit?: number;
  state?: ReconciliationState;
  min_severity?: Severity;
  diff?: DiffFilter;
  include_hypotheses?: boolean;
}

export interface AllFindings {
  items: Finding[];
  hypotheses: Finding[];
  /** True when the run has more findings than the UI loads at once. */
  truncated: boolean;
}

type Query = Record<string, string | number | boolean | undefined>;

interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
}

/** The largest page the API serves (`FindingsPage.limit` is capped at 500). */
const PAGE = 500;

/**
 * Typed access to the GVA REST API. Every call sends the bearer token when one is
 * stored, never puts it in a URL, and turns every failure into an `ApiError`.
 */
export class GvaClient {
  private readonly baseUrl: string;
  private readonly tokens: TokenStore;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: ClientOptions) {
    this.baseUrl = (options.baseUrl ?? globalThis.location?.origin ?? "").replace(/\/+$/, "");
    this.tokens = options.tokens;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  health(signal?: AbortSignal): Promise<HealthStatus> {
    return this.request("GET", "/health", { signal });
  }

  listTools(signal?: AbortSignal): Promise<ToolInfo[]> {
    return this.request("GET", "/tools", { signal });
  }

  startScan(request: ScanRequest): Promise<RunAccepted> {
    return this.request("POST", "/scans", { body: request });
  }

  startWorkflow(request: WorkflowRunRequest): Promise<RunAccepted> {
    return this.request("POST", "/workflows/runs", { body: request });
  }

  listRuns(query: RunsQuery = {}, signal?: AbortSignal): Promise<RunStatus[]> {
    return this.request("GET", "/runs", { query: { ...query }, signal });
  }

  getRun(runId: string, signal?: AbortSignal): Promise<RunStatus> {
    return this.request("GET", `/runs/${encodeURIComponent(runId)}`, { signal });
  }

  runFindings(runId: string, query: FindingsQuery = {}, signal?: AbortSignal): Promise<FindingsPage> {
    return this.request("GET", `/runs/${encodeURIComponent(runId)}/findings`, { query: { ...query }, signal });
  }

  /**
   * Every finding of a run, page by page, up to `cap`. Stops early if the server ever
   * hands back an offset that does not move forward, so a buggy server cannot loop us.
   */
  async allRunFindings(
    runId: string,
    query: Omit<FindingsQuery, "offset" | "limit"> = {},
    cap = 20_000,
    signal?: AbortSignal,
  ): Promise<AllFindings> {
    const items: Finding[] = [];
    const hypotheses: Finding[] = [];
    let offset = 0;
    for (;;) {
      const page = await this.runFindings(runId, { ...query, offset, limit: PAGE }, signal);
      items.push(...(page.items ?? []));
      if (offset === 0) hypotheses.push(...(page.hypotheses ?? []));
      const next = page.next_offset;
      if (items.length >= cap) {
        return { items: items.slice(0, cap), hypotheses, truncated: next != null || items.length > cap };
      }
      if (next == null || next <= offset) return { items, hypotheses, truncated: false };
      offset = next;
    }
  }

  /** Absolute URL of a run's event stream. Read it with `RunEventStream`, which sends the token. */
  eventsUrl(runId: string): string {
    return `${this.baseUrl}/runs/${encodeURIComponent(runId)}/events`;
  }

  authHeaders(): Record<string, string> {
    const token = this.tokens.get();
    return token ? { Authorization: `Bearer ${token}` } : {};
  }

  /** Where the bearer token is kept; the Settings page saves and forgets it here. */
  get tokenStore(): TokenStore {
    return this.tokens;
  }

  /** The fetch the event stream should use, so tests can swap it with the client's. */
  get fetcher(): typeof fetch {
    return this.fetchImpl;
  }

  private url(path: string, query?: Query): string {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value !== undefined) params.set(key, String(value));
    }
    const search = params.toString();
    return `${this.baseUrl}${path}${search ? `?${search}` : ""}`;
  }

  private async request<T>(method: "GET" | "POST", path: string, options: RequestOptions = {}): Promise<T> {
    const timeout = new AbortController();
    const timer = setTimeout(() => timeout.abort(), this.timeoutMs);
    const onOuterAbort = () => timeout.abort(options.signal?.reason);
    options.signal?.addEventListener("abort", onOuterAbort, { once: true });

    const headers: Record<string, string> = { Accept: "application/json", ...this.authHeaders() };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";

    let response: Response;
    try {
      response = await this.fetchImpl(this.url(path, options.query), {
        method,
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        signal: timeout.signal,
        credentials: "same-origin",
      });
    } catch (error) {
      // A caller that cancelled (a query going away) gets its own abort back untouched.
      if (options.signal?.aborted) throw error;
      throw timeout.signal.aborted ? ApiError.timeout(path) : ApiError.network(path);
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onOuterAbort);
    }

    if (!response.ok) throw await ApiError.fromResponse(response, path);
    try {
      return (await response.json()) as T;
    } catch {
      throw ApiError.unreadable(response.status, path);
    }
  }
}
