import { delay, http, HttpResponse, type HttpHandler } from "msw";

import type { ErrorBody, Finding, RunEvent, RunStatus, ScanRequest, WorkflowRunRequest } from "@/api/contract";

import {
  DIFF,
  HEALTH,
  HYPOTHESES,
  LEDGER,
  LEDGER_LLM_OFF,
  RUN_LLM_OFF,
  RUN_RUNNING,
  RUN_WORKFLOW,
  RUNS,
  TOOLS,
  WORKFLOW_EVENTS,
} from "./fixtures";

export interface MockOptions {
  /** When set, every route but /health needs `Authorization: Bearer <token>`. */
  requireToken?: string;
  /** Pause between streamed events; 0 in unit tests, ~50 ms for the Playwright demo. */
  eventDelayMs?: number;
}

/**
 * An in-memory stand-in for `gva serve` that follows the REST contract: same routes,
 * same status codes, `ErrorBody` errors and SSE frames. Used by Vitest (msw/node),
 * `npm run dev:mock` and the Playwright smoke test (msw/browser).
 */
export class MockApi {
  private readonly options: Required<MockOptions>;
  private readonly runs: RunStatus[] = RUNS.map((run) => ({ ...run }));
  private readonly events = new Map<string, RunEvent[]>([[RUN_WORKFLOW, WORKFLOW_EVENTS]]);
  private readonly ledgers = new Map<string, Finding[]>([
    [RUN_WORKFLOW, LEDGER],
    [RUN_LLM_OFF, LEDGER_LLM_OFF],
  ]);
  private counter = 0;
  /** The last request bodies, for assertions. */
  readonly received: unknown[] = [];

  constructor(options: MockOptions = {}) {
    this.options = { requireToken: options.requireToken ?? "", eventDelayMs: options.eventDelayMs ?? 0 };
  }

  handlers(): HttpHandler[] {
    return [
      http.get("*/health", ({ request }) => this.health(request)),
      http.get("*/tools", ({ request }) => this.guard(request) ?? HttpResponse.json(TOOLS)),
      http.post("*/scans", async ({ request }) => this.guard(request) ?? this.startScan(await request.json())),
      http.post("*/workflows/runs", async ({ request }) => this.guard(request) ?? this.startWorkflow(await request.json())),
      http.get("*/runs", ({ request }) => this.guard(request) ?? this.listRuns(new URL(request.url))),
      http.get("*/runs/:runId", ({ request, params }) => this.guard(request) ?? this.getRun(String(params.runId))),
      http.get("*/runs/:runId/findings", ({ request, params }) =>
        this.guard(request) ?? this.findings(String(params.runId), new URL(request.url)),
      ),
      http.get("*/runs/:runId/events", ({ request, params }) =>
        this.guard(request) ?? this.stream(String(params.runId), request.headers.get("Last-Event-ID")),
      ),
    ];
  }

  private error(status: number, code: string, detail: string): Response {
    const headers: Record<string, string> = status === 401 ? { "WWW-Authenticate": "Bearer" } : {};
    const body: ErrorBody = { code, detail };
    return HttpResponse.json(body, { status, headers });
  }

  /** Like the server: callers without the token learn only status, version and that a token is needed. */
  private health(request: Request): Response {
    const required = Boolean(this.options.requireToken);
    if (required && this.guard(request)) {
      return HttpResponse.json({ status: HEALTH.status, version: HEALTH.version, auth_required: true });
    }
    return HttpResponse.json({ ...HEALTH, auth_required: required });
  }

  private guard(request: Request): Response | undefined {
    const token = this.options.requireToken;
    if (!token) return undefined;
    if (request.headers.get("Authorization") === `Bearer ${token}`) return undefined;
    return this.error(401, "unauthorized", "This server needs an API token.");
  }

  private run(runId: string): RunStatus | undefined {
    return this.runs.find((run) => run.run_id === runId);
  }

  private accept(kind: RunStatus["kind"], name: string) {
    this.counter += 1;
    const runId = `r-mock${String(this.counter).padStart(4, "0")}`;
    this.runs.unshift({
      run_id: runId,
      kind,
      name,
      state: "running",
      created: new Date().toISOString(),
      started: new Date().toISOString(),
      finding_counts: {},
      hypothesis_count: 0,
      errors: {},
    });
    // New runs replay the workflow fixture so the progress view has something to show.
    this.events.set(
      runId,
      WORKFLOW_EVENTS.map((event) => ({ ...event, run_id: runId })),
    );
    this.ledgers.set(runId, LEDGER);
    return HttpResponse.json(
      {
        run_id: runId,
        status_url: `/runs/${runId}`,
        events_url: `/runs/${runId}/events`,
        findings_url: `/runs/${runId}/findings`,
      },
      { status: 202 },
    );
  }

  private startScan(body: unknown) {
    this.received.push(body);
    const request = body as Partial<ScanRequest>;
    if (!request || typeof request.tool !== "string" || !request.tool) {
      return this.error(422, "validation_error", "tool: field required");
    }
    const tool = TOOLS.find((item) => item.name === request.tool);
    if (!tool) return this.error(404, "not_found", `No tool named ${request.tool}.`);
    if (tool.status !== "ok") return this.error(503, "tool_unavailable", tool.status);
    if (request.target === "10.0.0.1") {
      return this.error(403, "scope_violation", "10.0.0.1 is denied by the scope (deny.cidrs 10.0.0.1/32).");
    }
    return this.accept("tool", tool.name);
  }

  private startWorkflow(body: unknown) {
    this.received.push(body);
    const request = body as Partial<WorkflowRunRequest>;
    if (!request || (request.workflow == null) === (request.workflow_path == null)) {
      return this.error(422, "validation_error", "give exactly one of workflow (YAML text) or workflow_path");
    }
    if (request.workflow_path === "missing.yaml") return this.error(404, "not_found", "No workflow at missing.yaml.");
    const name = request.workflow?.match(/^name:\s*(.+)$/m)?.[1]?.trim() ?? "workflow";
    return this.accept("workflow", name);
  }

  private listRuns(url: URL) {
    const state = url.searchParams.get("state");
    const kind = url.searchParams.get("kind");
    const offset = Number(url.searchParams.get("offset") ?? 0);
    const limit = Number(url.searchParams.get("limit") ?? 50);
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
      return this.error(422, "validation_error", "limit must be between 1 and 500");
    }
    const runs = this.runs.filter((run) => (!state || run.state === state) && (!kind || run.kind === kind));
    return HttpResponse.json(runs.slice(offset, offset + limit));
  }

  private getRun(runId: string) {
    const run = this.run(runId);
    return run ? HttpResponse.json(run) : this.error(404, "not_found", `No run with id ${runId}.`);
  }

  private findings(runId: string, url: URL) {
    const run = this.run(runId);
    if (!run) return this.error(404, "not_found", `No run with id ${runId}.`);
    if (run.state === "running" || run.state === "queued") {
      return this.error(409, "run_not_finished", "The run is still going. Follow its events for live findings.");
    }
    const diff = url.searchParams.get("diff") as keyof typeof DIFF | null;
    const all = diff ? (DIFF[diff] ?? []) : (this.ledgers.get(runId) ?? []);
    const offset = Number(url.searchParams.get("offset") ?? 0);
    const limit = Math.min(Number(url.searchParams.get("limit") ?? 100), 500);
    const items = all.slice(offset, offset + limit);
    const next = offset + limit < all.length ? offset + limit : null;
    const withHypotheses = url.searchParams.get("include_hypotheses") === "true" && runId === RUN_WORKFLOW;
    return HttpResponse.json({
      run_id: runId,
      total: all.length,
      offset,
      limit,
      next_offset: next,
      diff,
      items,
      hypotheses: withHypotheses && !diff ? HYPOTHESES : [],
    });
  }

  private stream(runId: string, lastEventId: string | null) {
    if (!this.run(runId)) return this.error(404, "not_found", `No run with id ${runId}.`);
    const history = runId === RUN_RUNNING ? WORKFLOW_EVENTS.slice(0, 14) : (this.events.get(runId) ?? []);
    const start = Math.max(0, Number(lastEventId ?? 0) || 0);
    const pause = this.options.eventDelayMs;
    const encoder = new TextEncoder();
    const finishes = history.at(-1)?.kind === "run_finished";
    const record = this.run(runId);
    // Like the real server, a run that streamed its last event is over when the stream ends.
    const settle = () => {
      if (!finishes || !record || (record.state !== "running" && record.state !== "queued")) return;
      const data = history.at(-1)?.data ?? {};
      record.state = "succeeded";
      record.finished = new Date().toISOString();
      record.exit_code = typeof data.exit_code === "number" ? data.exit_code : 0;
      record.finding_counts = (data.finding_counts as RunStatus["finding_counts"]) ?? {};
    };
    const body = new ReadableStream<Uint8Array>({
      async start(controller) {
        for (let index = start; index < history.length; index += 1) {
          if (pause) await delay(pause);
          const event = { ...history[index]!, run_id: runId };
          controller.enqueue(encoder.encode(`id: ${index + 1}\nevent: ${event.kind}\ndata: ${JSON.stringify(event)}\n\n`));
        }
        // A run that is still going keeps the connection open with pings, like the real server.
        if (!finishes) controller.enqueue(encoder.encode(": ping\n\n"));
        else {
          settle();
          controller.close();
        }
      },
    });
    return new HttpResponse(body, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" } });
  }
}
