import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { LEDGER, RUN_RUNNING, RUN_WORKFLOW, TOOLS } from "@/mocks/fixtures";
import { MockApi } from "@/mocks/handlers";
import { mockServer, TEST_ORIGIN } from "@/mocks/node";

import { GvaClient } from "./client";
import { ApiError } from "./errors";
import { TokenStore } from "./token";

const { api, server } = mockServer();
const seen: Request[] = [];

beforeAll(() => {
  server.listen({ onUnhandledFrame: "error" });
  server.events.on("request:start", ({ request }) => {
    seen.push(request.clone());
  });
});
afterEach(() => {
  server.resetHandlers();
  seen.length = 0;
});
afterAll(() => server.close());

function client(token?: string, timeoutMs?: number): GvaClient {
  const tokens = new TokenStore(window.sessionStorage);
  if (token) tokens.set(token);
  return new GvaClient({ baseUrl: TEST_ORIGIN, tokens, timeoutMs });
}

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError);
    return error as ApiError;
  }
  throw new Error("expected the call to fail");
}

describe("GvaClient", () => {
  it("sends the bearer token when one is stored", async () => {
    await client("s3cret").listTools();
    expect(seen[0]!.headers.get("Authorization")).toBe("Bearer s3cret");
  });

  it("sends no Authorization header without a token", async () => {
    await client().listTools();
    expect(seen[0]!.headers.has("Authorization")).toBe(false);
  });

  it("never puts the token in a URL", async () => {
    const c = client("s3cret");
    await c.listTools();
    await c.listRuns({ state: "running" });
    await c.getRun(RUN_WORKFLOW);
    expect(c.eventsUrl(RUN_WORKFLOW)).not.toContain("s3cret");
    for (const request of seen) expect(request.url).not.toContain("s3cret");
  });

  it("encodes hostile run ids into a single path segment", async () => {
    let path = "";
    server.use(
      http.get("*/runs/:runId", ({ request }) => {
        path = new URL(request.url).pathname;
        return HttpResponse.json({ code: "not_found", detail: "nope" }, { status: 404 });
      }),
    );
    await failure(client().getRun("../x?y#z"));
    expect(path).toBe("/runs/..%2Fx%3Fy%23z");
  });

  it("strips trailing slashes from the base URL", () => {
    const c = new GvaClient({ baseUrl: `${TEST_ORIGIN}///`, tokens: new TokenStore(null) });
    expect(c.eventsUrl("r-1")).toBe(`${TEST_ORIGIN}/runs/r-1/events`);
  });

  it("posts the scan request as JSON and returns the accepted run", async () => {
    const accepted = await client().startScan({ tool: "nmap", target: "198.51.100.23", inputs: { profile: 2 } });
    expect(accepted.run_id).toMatch(/^r-mock/);
    expect(accepted.events_url).toBe(`/runs/${accepted.run_id}/events`);
    expect(seen[0]!.headers.get("Content-Type")).toBe("application/json");
    expect(api.received.at(-1)).toEqual({ tool: "nmap", target: "198.51.100.23", inputs: { profile: 2 } });
  });

  it.each([
    [{ tool: "" }, 422, "validation_error"],
    [{ tool: "nmap", target: "10.0.0.1" }, 403, "scope_violation"],
    [{ tool: "nope" }, 404, "not_found"],
    [{ tool: "pcap" }, 503, "tool_unavailable"],
  ])("maps the server's ErrorBody for %j", async (request, status, code) => {
    const error = await failure(client().startScan(request));
    expect(error.status).toBe(status);
    expect(error.code).toBe(code);
    expect(error.detail.length).toBeGreaterThan(0);
  });

  it("maps 428 prompt_required", async () => {
    server.use(
      http.post("*/scans", () =>
        HttpResponse.json({ code: "prompt_required", detail: "Needs an MFA code." }, { status: 428 }),
      ),
    );
    const error = await failure(client().startScan({ tool: "nmap" }));
    expect(error.code).toBe("prompt_required");
  });

  it("never copies the request body (and its MFA code) into an error", async () => {
    const error = await failure(client().startScan({ tool: "nmap", target: "10.0.0.1", mfa_token: "123456" }));
    expect(JSON.stringify(error)).not.toContain("123456");
    expect(error.message).not.toContain("123456");
  });

  it("flags 401 as an auth error and recovers with the right token", async () => {
    server.use(...new MockApi({ requireToken: "right" }).handlers());
    const error = await failure(client("wrong").listTools());
    expect(error.isAuth()).toBe(true);
    expect(error.code).toBe("unauthorized");
    await expect(client("right").listTools()).resolves.toHaveLength(TOOLS.length);
  });

  it("flags 409 for a run that is still going", async () => {
    const error = await failure(client().runFindings(RUN_RUNNING));
    expect(error.isNotFinished()).toBe(true);
  });

  it("gives an http_500 code for a non-JSON error page", async () => {
    server.use(http.get("*/tools", () => new HttpResponse("<html>boom</html>", { status: 500 })));
    const error = await failure(client().listTools());
    expect(error.code).toBe("http_500");
    expect(error.isRetryable()).toBe(true);
  });

  it("reports a network failure as status 0", async () => {
    server.use(http.get("*/tools", () => HttpResponse.error()));
    const error = await failure(client().listTools());
    expect(error.status).toBe(0);
    expect(error.code).toBe("network");
  });

  it("times out a server that never answers", async () => {
    server.use(http.get("*/tools", () => new Promise<Response>(() => undefined)));
    const error = await failure(client(undefined, 30).listTools());
    expect(error.code).toBe("timeout");
  });

  it("passes a caller's abort through untouched", async () => {
    server.use(http.get("*/tools", () => new Promise<Response>(() => undefined)));
    const controller = new AbortController();
    const pending = client().listTools(controller.signal);
    controller.abort();
    await expect(pending).rejects.not.toBeInstanceOf(ApiError);
  });

  it("rejects a 200 whose body is not JSON", async () => {
    server.use(http.get("*/tools", () => new HttpResponse("not json", { status: 200 })));
    const error = await failure(client().listTools());
    expect(error.code).toBe("unreadable");
  });

  it("collects every page of findings", async () => {
    const all = await client().allRunFindings(RUN_WORKFLOW, { include_hypotheses: true });
    expect(all.items.map((f) => f.fingerprint)).toEqual(LEDGER.map((f) => f.fingerprint));
    expect(all.hypotheses).toHaveLength(2);
    expect(all.truncated).toBe(false);
  });

  it("stops at the cap and says the list is truncated", async () => {
    server.use(
      http.get("*/runs/:runId/findings", ({ request }) => {
        const offset = Number(new URL(request.url).searchParams.get("offset"));
        return HttpResponse.json({ total: 100_000, limit: 500, offset, next_offset: offset + 500, items: LEDGER });
      }),
    );
    const all = await client().allRunFindings(RUN_WORKFLOW, {}, 20);
    expect(all.items).toHaveLength(20);
    expect(all.truncated).toBe(true);
  });

  it("does not loop when the server repeats an offset", async () => {
    const handler = vi.fn(() => HttpResponse.json({ total: 9, limit: 500, offset: 0, next_offset: 0, items: LEDGER }));
    server.use(http.get("*/runs/:runId/findings", handler));
    const all = await client().allRunFindings(RUN_WORKFLOW);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(all.items).toHaveLength(LEDGER.length);
  });

  it("tolerates a page with no items field", async () => {
    server.use(http.get("*/runs/:runId/findings", () => HttpResponse.json({ total: 0, limit: 500 })));
    const all = await client().allRunFindings(RUN_WORKFLOW);
    expect(all).toEqual({ items: [], hypotheses: [], truncated: false });
  });
});
