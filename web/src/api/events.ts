import type { GvaClient } from "./client";
import type { EventKind, RunEvent } from "./contract";

export interface SseFrame {
  id?: string;
  event?: string;
  data: string;
  retry?: number;
}

/**
 * Incremental parser for the `text/event-stream` format (WHATWG HTML, "server-sent
 * events"). Feed it decoded text in whatever chunks the network delivers; it returns the
 * complete frames. A frame or line larger than `maxFrame` characters is thrown away and
 * counted in `discarded`, so a hostile server cannot make the page hold unbounded text.
 */
export class SseParser {
  static readonly MAX_FRAME = 1 << 20;

  /** Frames dropped for being too large. */
  discarded = 0;
  /** The last `id:` seen, kept across frames as the spec requires. */
  lastEventId: string | undefined;

  private buffer = "";
  private started = false;
  private data: string[] = [];
  private dataSize = 0;
  private frameId: string | undefined;
  private event: string | undefined;
  private retry: number | undefined;
  private oversized = false;

  constructor(private readonly maxFrame = SseParser.MAX_FRAME) {}

  push(chunk: string): SseFrame[] {
    if (!this.started) {
      this.started = chunk.length > 0;
      if (chunk.startsWith("﻿")) chunk = chunk.slice(1);
    }
    this.buffer += chunk;
    const frames: SseFrame[] = [];
    for (;;) {
      const match = /\r\n|\r|\n/.exec(this.buffer);
      if (!match) break;
      // A lone \r at the very end may be the first half of \r\n; wait for the next chunk.
      if (match[0] === "\r" && match.index === this.buffer.length - 1) break;
      const line = this.buffer.slice(0, match.index);
      this.buffer = this.buffer.slice(match.index + match[0].length);
      const frame = this.line(line);
      if (frame) frames.push(frame);
    }
    if (this.buffer.length > this.maxFrame) {
      this.buffer = "";
      this.oversized = true;
    }
    return frames;
  }

  private line(line: string): SseFrame | null {
    if (line === "") return this.dispatch();
    if (line.startsWith(":")) return null;
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "data":
        this.dataSize += value.length + 1;
        if (this.dataSize > this.maxFrame) this.oversized = true;
        else this.data.push(value);
        break;
      case "event":
        this.event = value;
        break;
      case "id":
        if (!value.includes("\0")) {
          this.frameId = value;
          this.lastEventId = value;
        }
        break;
      case "retry":
        if (/^\d+$/.test(value)) this.retry = Number(value);
        break;
      default:
        break;
    }
    return null;
  }

  private dispatch(): SseFrame | null {
    const frame: SseFrame | null =
      this.oversized || this.data.length === 0
        ? null
        : { data: this.data.join("\n"), id: this.frameId, event: this.event, retry: this.retry };
    if (this.oversized) this.discarded += 1;
    this.data = [];
    this.dataSize = 0;
    this.frameId = undefined;
    this.event = undefined;
    this.retry = undefined;
    this.oversized = false;
    return frame;
  }
}

export type StreamStatus = "connecting" | "open" | "reconnecting" | "closed" | "failed" | "unauthorized";

export interface StreamOptions {
  maxRetries?: number;
  backoffMs?: (attempt: number) => number;
  /** Waits between reconnects. Tests pass one that resolves at once. */
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

// A record, not a list, so the compiler flags a kind added to the contract but not here.
const KNOWN_KINDS: Record<EventKind, true> = {
  run_started: true,
  step_started: true,
  stage: true,
  progress: true,
  provider_done: true,
  finding: true,
  warning: true,
  error: true,
  run_finished: true,
};
const KINDS: ReadonlySet<string> = new Set(Object.keys(KNOWN_KINDS));

function defaultSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

/**
 * Follows `GET /runs/{id}/events`. Uses fetch rather than EventSource so the bearer token
 * can be sent. Reconnects with `Last-Event-ID` after a drop, never delivers the same event
 * twice, and stops after `run_finished`. Malformed frames, frames for another run and
 * frames with an unknown `kind` are skipped and counted, never thrown.
 */
export class RunEventStream {
  /** Frames that were not a usable `RunEvent` for this run. */
  skipped = 0;

  private readonly maxRetries: number;
  private readonly backoffMs: (attempt: number) => number;
  private readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>;
  private readonly seen = new Set<string>();
  /** Events handed to the caller so far, across reconnects. */
  private delivered = 0;
  private lastEventId: string | undefined;

  constructor(
    private readonly client: GvaClient,
    private readonly runId: string,
    options: StreamOptions = {},
  ) {
    this.maxRetries = options.maxRetries ?? 8;
    this.backoffMs = options.backoffMs ?? ((attempt) => Math.min(500 * 2 ** (attempt - 1), 10_000));
    this.sleep = options.sleep ?? defaultSleep;
  }

  /** Start following the run. Returns a function that stops it. */
  start(onEvent: (event: RunEvent) => void, onStatus: (status: StreamStatus) => void): () => void {
    const controller = new AbortController();
    void this.follow(onEvent, onStatus, controller.signal);
    return () => controller.abort();
  }

  private async follow(
    onEvent: (event: RunEvent) => void,
    onStatus: (status: StreamStatus) => void,
    signal: AbortSignal,
  ): Promise<void> {
    let attempt = 0;
    while (!signal.aborted) {
      onStatus(attempt === 0 ? "connecting" : "reconnecting");
      const before = this.delivered;
      try {
        const outcome = await this.connect(onEvent, onStatus, signal);
        if (outcome !== "dropped") {
          onStatus(outcome);
          return;
        }
        // Only a connection that made progress resets the backoff; a server that keeps
        // closing at once must not be hammered forever.
        if (this.delivered > before) attempt = 0;
      } catch {
        if (signal.aborted) return;
      }
      attempt += 1;
      if (attempt > this.maxRetries) {
        onStatus("failed");
        return;
      }
      await this.sleep(this.backoffMs(attempt), signal);
    }
  }

  /** One connection. Resolves with how it ended; throws on network errors (which are retried). */
  private async connect(
    onEvent: (event: RunEvent) => void,
    onStatus: (status: StreamStatus) => void,
    signal: AbortSignal,
  ): Promise<"closed" | "failed" | "unauthorized" | "dropped"> {
    const headers: Record<string, string> = { Accept: "text/event-stream", ...this.client.authHeaders() };
    if (this.lastEventId) headers["Last-Event-ID"] = this.lastEventId;
    const response = await this.client.fetcher(this.client.eventsUrl(this.runId), {
      headers,
      signal,
      cache: "no-store",
      credentials: "same-origin",
    });
    if (response.status === 401 || response.status === 403) return "unauthorized";
    if (response.status === 404) return "failed";
    if (!response.ok || !response.body) throw new Error(`event stream answered ${response.status}`);

    onStatus("open");
    const parser = new SseParser();
    const decoder = new TextDecoder();
    const reader = response.body.getReader();
    // Browsers fail a pending read when the request is aborted, but not every fetch does (mocked
    // and polyfilled ones often leave it hanging). Cancel the reader ourselves so stopping is
    // immediate everywhere.
    const onAbort = () => void reader.cancel(signal.reason).catch(() => undefined);
    signal.addEventListener("abort", onAbort, { once: true });
    try {
      for (;;) {
        const { value, done } = await reader.read();
        // A read cut short by our own cancel is a stop, not a dropped connection to retry.
        if (signal.aborted) throw signal.reason;
        if (done) return "dropped";
        for (const frame of parser.push(decoder.decode(value, { stream: true }))) {
          if (this.deliver(frame, onEvent)) return "closed";
        }
      }
    } finally {
      signal.removeEventListener("abort", onAbort);
      // Stop the download when we leave early (run finished or the caller unsubscribed).
      void reader.cancel().catch(() => undefined);
    }
  }

  /** Hand one frame to the caller. Returns true when the run has finished. */
  private deliver(frame: SseFrame, onEvent: (event: RunEvent) => void): boolean {
    if (frame.id !== undefined) {
      if (this.seen.has(frame.id)) return false;
      this.seen.add(frame.id);
      this.lastEventId = frame.id;
    }
    let event: unknown;
    try {
      event = JSON.parse(frame.data);
    } catch {
      this.skipped += 1;
      return false;
    }
    if (!RunEventStream.isRunEvent(event) || event.run_id !== this.runId) {
      this.skipped += 1;
      return false;
    }
    this.delivered += 1;
    onEvent(event);
    return event.kind === "run_finished";
  }

  private static isRunEvent(value: unknown): value is RunEvent {
    if (typeof value !== "object" || value === null) return false;
    const candidate = value as Record<string, unknown>;
    return typeof candidate.run_id === "string" && typeof candidate.kind === "string" && KINDS.has(candidate.kind);
  }
}
