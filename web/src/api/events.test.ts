import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { RUN_WORKFLOW, WORKFLOW_EVENTS } from "@/mocks/fixtures";
import { mockServer, TEST_ORIGIN } from "@/mocks/node";

import { GvaClient } from "./client";
import type { RunEvent } from "./contract";
import { RunEventStream, SseParser, type StreamStatus } from "./events";
import { TokenStore } from "./token";

describe("SseParser", () => {
  it("joins a frame split across chunks", () => {
    const parser = new SseParser();
    expect(parser.push('id: 1\nevent: stage\nda')).toEqual([]);
    expect(parser.push('ta: {"a":1}\n')).toEqual([]);
    expect(parser.push("\n")).toEqual([{ id: "1", event: "stage", data: '{"a":1}', retry: undefined }]);
  });

  it("accepts CRLF, CR and LF line endings, including a CRLF split between chunks", () => {
    const parser = new SseParser();
    const frames = [...parser.push("data: a\r\n\r\ndata: b\r\rdata: c\n\ndata: d\r"), ...parser.push("\n\r\n")];
    expect(frames.map((f) => f.data)).toEqual(["a", "b", "c", "d"]);
  });

  it("joins multi-line data with newlines", () => {
    expect(new SseParser().push("data: one\ndata: two\ndata:three\n\n")[0]!.data).toBe("one\ntwo\nthree");
  });

  it("ignores comments, pings and unknown fields", () => {
    const frames = new SseParser().push(": ping\n\nfoo: bar\nnocolon\ndata: x\n\n");
    expect(frames).toEqual([{ data: "x", id: undefined, event: undefined, retry: undefined }]);
  });

  it("drops a byte order mark only at the start of the stream", () => {
    const parser = new SseParser();
    expect(parser.push("﻿data: a\n\n")[0]!.data).toBe("a");
    expect(parser.push("data: ﻿b\n\n")[0]!.data).toBe("﻿b");
  });

  it("does not dispatch a frame without data", () => {
    expect(new SseParser().push("id: 4\nevent: stage\n\n")).toEqual([]);
  });

  it("keeps the last event id across frames", () => {
    const parser = new SseParser();
    parser.push("id: 7\ndata: a\n\ndata: b\n\n");
    expect(parser.lastEventId).toBe("7");
  });

  it("ignores an id containing NUL and a non-numeric retry", () => {
    const frame = new SseParser().push("id: a\0b\nretry: 1e3\ndata: x\n\n")[0]!;
    expect(frame.id).toBeUndefined();
    expect(frame.retry).toBeUndefined();
  });

  it("discards an oversized frame and keeps going", () => {
    const parser = new SseParser(64);
    const frames = parser.push(`data: ${"x".repeat(100)}\n\ndata: ok\n\n`);
    expect(frames.map((f) => f.data)).toEqual(["ok"]);
    expect(parser.discarded).toBe(1);
  });

  it("drops an endless line instead of buffering it forever", () => {
    const parser = new SseParser(64);
    parser.push("data: " + "y".repeat(200));
    expect(parser.push("\n\ndata: next\n\n").map((f) => f.data)).toEqual(["next"]);
  });
});

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function frames(events: RunEvent[], firstId = 1): string {
  return events.map((e, i) => `id: ${firstId + i}\nevent: ${e.kind}\ndata: ${JSON.stringify(e)}\n\n`).join("");
}

function sse(body: string, status = 200): HttpResponse<ReadableStream> {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(body));
      controller.close();
    },
  });
  return new HttpResponse(stream, { status, headers: { "Content-Type": "text/event-stream" } });
}

/** Run a stream to its end and collect what it reported. */
function follow(runId = RUN_WORKFLOW, maxRetries = 3) {
  const client = new GvaClient({ baseUrl: TEST_ORIGIN, tokens: new TokenStore(window.sessionStorage) });
  const stream = new RunEventStream(client, runId, { maxRetries, sleep: () => Promise.resolve() });
  const events: RunEvent[] = [];
  const statuses: StreamStatus[] = [];
  return new Promise<{ events: RunEvent[]; statuses: StreamStatus[]; stream: RunEventStream }>((resolve) => {
    stream.start(
      (event) => events.push(event),
      (status) => {
        statuses.push(status);
        if (["closed", "failed", "unauthorized"].includes(status)) resolve({ events, statuses, stream });
      },
    );
  });
}

describe("RunEventStream", () => {
  it("delivers the run's events in order and closes after run_finished", async () => {
    const { events, statuses } = await follow();
    expect(events.map((e) => e.kind)).toEqual(WORKFLOW_EVENTS.map((e) => e.kind));
    expect(statuses).toEqual(["connecting", "open", "closed"]);
  });

  it("resumes with Last-Event-ID after a drop and never repeats an event", async () => {
    const seenIds: (string | null)[] = [];
    let call = 0;
    server.use(
      http.get("*/runs/:runId/events", ({ request }) => {
        seenIds.push(request.headers.get("Last-Event-ID"));
        call += 1;
        // First connection drops after three events; the retry replays one of them too.
        return call === 1 ? sse(frames(WORKFLOW_EVENTS.slice(0, 3))) : sse(frames(WORKFLOW_EVENTS.slice(2), 3));
      }),
    );
    const { events, statuses } = await follow();
    expect(seenIds).toEqual([null, "3"]);
    expect(events).toHaveLength(WORKFLOW_EVENTS.length);
    expect(statuses).toContain("reconnecting");
    expect(statuses.at(-1)).toBe("closed");
  });

  it("does not retry when the server wants a token", async () => {
    let calls = 0;
    server.use(
      http.get("*/runs/:runId/events", () => {
        calls += 1;
        return HttpResponse.json({ code: "unauthorized", detail: "token" }, { status: 401 });
      }),
    );
    const { statuses } = await follow();
    expect(statuses.at(-1)).toBe("unauthorized");
    expect(calls).toBe(1);
  });

  it("fails without retrying for an unknown run", async () => {
    const { statuses } = await follow("r-unknown");
    expect(statuses).toEqual(["connecting", "failed"]);
  });

  it("gives up after the retry budget on a server that keeps erroring", async () => {
    const handler = vi.fn(() => new HttpResponse("down", { status: 503 }));
    server.use(http.get("*/runs/:runId/events", handler));
    const { statuses } = await follow(RUN_WORKFLOW, 2);
    expect(handler).toHaveBeenCalledTimes(3);
    expect(statuses.at(-1)).toBe("failed");
  });

  it("gives up after the retry budget on network errors", async () => {
    server.use(http.get("*/runs/:runId/events", () => HttpResponse.error()));
    const { statuses } = await follow(RUN_WORKFLOW, 1);
    expect(statuses).toEqual(["connecting", "reconnecting", "failed"]);
  });

  it("gives up on a server that keeps closing the stream without sending anything", async () => {
    const handler = vi.fn(() => sse(": ping\n\n"));
    server.use(http.get("*/runs/:runId/events", handler));
    const { statuses } = await follow(RUN_WORKFLOW, 2);
    expect(handler).toHaveBeenCalledTimes(3);
    expect(statuses.at(-1)).toBe("failed");
  });

  it("skips malformed JSON, foreign runs and unknown kinds", async () => {
    const finished = WORKFLOW_EVENTS.at(-1)!;
    const body =
      "id: 1\ndata: {not json\n\n" +
      `id: 2\ndata: ${JSON.stringify({ ...finished, kind: "stage", run_id: "r-other" })}\n\n` +
      `id: 3\ndata: ${JSON.stringify({ ...finished, kind: "brand_new_kind" })}\n\n` +
      'id: 4\ndata: ["an","array"]\n\n' +
      "id: 5\ndata: null\n\n" +
      `id: 6\ndata: ${JSON.stringify(finished)}\n\n`;
    server.use(http.get("*/runs/:runId/events", () => sse(body)));
    const { events, stream } = await follow();
    expect(events.map((e) => e.kind)).toEqual(["run_finished"]);
    expect(stream.skipped).toBe(5);
  });

  it("stops reading when unsubscribed", async () => {
    let cancelled = false;
    // MSW's fetch interceptor does not pass a reader's cancel back to the mocked body, so this
    // test answers with a plain Response instead. That fetch also ignores the abort signal, which
    // checks that the stream stops reading on its own rather than relying on fetch to do it.
    const fetchStream: typeof fetch = async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(frames(WORKFLOW_EVENTS.slice(0, 1))));
        },
        cancel() {
          cancelled = true;
        },
      });
      return new Response(stream, { headers: { "Content-Type": "text/event-stream" } });
    };
    const client = new GvaClient({ baseUrl: TEST_ORIGIN, tokens: new TokenStore(null), fetch: fetchStream });
    const stream = new RunEventStream(client, RUN_WORKFLOW);
    const statuses: StreamStatus[] = [];
    let stop = () => {};
    await new Promise<void>((resolve) => {
      stop = stream.start(
        () => resolve(),
        (status) => statuses.push(status),
      );
    });
    stop();
    await vi.waitFor(() => expect(cancelled).toBe(true));
    expect(statuses).not.toContain("reconnecting");
  });

  it("sends the bearer token on the stream request", async () => {
    let auth: string | null = null;
    server.use(
      http.get("*/runs/:runId/events", ({ request }) => {
        auth = request.headers.get("Authorization");
        return sse(frames([WORKFLOW_EVENTS.at(-1)!]));
      }),
    );
    window.sessionStorage.setItem("gva.token", "tok");
    await follow();
    expect(auth).toBe("Bearer tok");
  });
});
