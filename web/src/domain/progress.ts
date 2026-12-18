import type { RunEvent } from "@/api/contract";

export const STAGES = ["D", "Q", "B", "R", "V", "A", "O"] as const;
export type Stage = (typeof STAGES)[number];

export const STAGE_NAMES: Record<Stage, string> = {
  D: "Deterministic",
  Q: "Quarantine",
  B: "Blind analysis",
  R: "Reveal and reconcile",
  V: "Verify",
  A: "Aggregate",
  O: "Output",
};

/**
 * `na` marks a stage that does not happen in that row (providers do not run D, for example);
 * `skipped` marks the stages of a row after one of them failed.
 */
export type CellState = "na" | "idle" | "running" | "done" | "failed" | "skipped";
export type RunPhase = "pending" | "running" | "finished" | "failed";

/** The row for stages every provider shares (D, Q, A, O, and anything without a provider). */
export const PIPELINE_ROW = "pipeline";
const PIPELINE_STAGES: ReadonlySet<Stage> = new Set(["D", "Q", "A", "O"]);
const PROVIDER_STAGES: ReadonlySet<Stage> = new Set(["B", "R", "V"]);

/** Newest activity entries kept; older ones are dropped and counted. */
export const ACTIVITY_LIMIT = 200;
/** Longest text kept from one event, so one huge message cannot swamp the page. */
const MAX_TEXT = 500;

/** One counter a tool, feed or provider reports through `progress` events. */
export interface LiveTask {
  /** Stable key: the same task in another step or for another provider is another task. */
  key: string;
  task: string;
  stepId: string | null;
  provider: string | null;
  current: number;
  /** Null while the size is not known yet. */
  total: number | null;
  unit: string;
  /** What is being worked on now: a host, a feed, an object key. */
  item: string | null;
  /** 0 to 100, or null while the size is not known. */
  percent: number | null;
  done: boolean;
  /** The task ended before reaching its total (it raised, or the run ended under it). */
  stopped: boolean;
  message: string;
  updated: string | null;
}

export type ActivityKind = "step" | "stage" | "task" | "provider" | "warning" | "error";

/** One line of the activity log. `verbose` lines are routine and hidden unless asked for. */
export interface ActivityEntry {
  seq: number;
  ts: string | null;
  kind: ActivityKind;
  text: string;
  stepId: string | null;
  provider: string | null;
  /** Short `key: value` details from the event's data (never the raw object). */
  details: readonly string[];
  verbose: boolean;
  /** For provider results: false when the provider reported a failure. */
  ok: boolean;
}

export interface ProgressCell {
  row: string;
  stage: Stage;
  state: CellState;
}

type Grid = ReadonlyMap<string, readonly CellState[]>;

interface State {
  runId: string;
  grid: Grid;
  phase: RunPhase;
  exitCode: number | null;
  step: string | null;
  stepsStarted: number;
  findings: ReadonlySet<string>;
  warnings: readonly string[];
  errors: readonly string[];
  ignored: number;
  tasks: ReadonlyMap<string, LiveTask>;
  activity: readonly ActivityEntry[];
  activityDropped: number;
  seq: number;
}

function clip(value: string): string {
  return value.length > MAX_TEXT ? `${value.slice(0, MAX_TEXT)}…` : value;
}

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Short, flat `key: value` pairs from an event's data; nested values and the stage letter are left out. */
function details(data: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(data)) {
    if (key === "stage" || out.length >= 6) continue;
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      out.push(clip(`${key}: ${String(value)}`).slice(0, 120));
    }
  }
  return out;
}

const BYTE_UNITS = ["B", "KB", "MB", "GB"] as const;

/** `3_400_000, "bytes"` -> `"3.2 MB"`; other units read `"12 hosts"`. Matches the CLI. */
export function humanCount(value: number, unit: string): string {
  if (unit === "bytes") {
    let size = value;
    for (const suffix of BYTE_UNITS) {
      if (size < 1024 || suffix === "GB") return suffix === "B" ? `${Math.round(size)} B` : `${size.toFixed(1)} ${suffix}`;
      size /= 1024;
    }
  }
  return `${Math.trunc(value)} ${unit}`.trimEnd();
}

/** "2 of 3 hosts", "1.5 MB of 4.0 MB", or just "12 hosts" while the total is unknown. */
export function taskCounts(task: Pick<LiveTask, "current" | "total" | "unit">): string {
  if (task.total === null) return humanCount(task.current, task.unit);
  if (task.unit === "bytes") return `${humanCount(task.current, task.unit)} of ${humanCount(task.total, task.unit)}`;
  return `${Math.trunc(task.current)} of ${humanCount(task.total, task.unit)}`;
}

function isStage(value: unknown): value is Stage {
  return typeof value === "string" && (STAGES as readonly string[]).includes(value);
}

function freshRow(row: string): CellState[] {
  const applicable = row === PIPELINE_ROW ? PIPELINE_STAGES : PROVIDER_STAGES;
  return STAGES.map((stage) => (applicable.has(stage) ? "idle" : "na"));
}

/**
 * Folds `RunEvent`s into a stage-by-provider matrix for the progress view. Immutable:
 * `apply` returns a new value, so React can compare by reference. It only reflects what
 * the server reported; it never decides what a run found.
 *
 * In a workflow each step runs the stages again, so a `step_started` event clears the
 * matrix for the new step (provider rows stay, so the layout does not jump).
 */
export class RunProgress {
  private constructor(private readonly s: State) {}

  static empty(runId: string): RunProgress {
    return new RunProgress({
      runId,
      grid: new Map([[PIPELINE_ROW, freshRow(PIPELINE_ROW)]]),
      phase: "pending",
      exitCode: null,
      step: null,
      stepsStarted: 0,
      findings: new Set(),
      warnings: [],
      errors: [],
      ignored: 0,
      tasks: new Map(),
      activity: [],
      activityDropped: 0,
      seq: 0,
    });
  }

  static from(runId: string, events: readonly RunEvent[]): RunProgress {
    return events.reduce((progress, event) => progress.apply(event), RunProgress.empty(runId));
  }

  get runId(): string {
    return this.s.runId;
  }
  get phase(): RunPhase {
    return this.s.phase;
  }
  get exitCode(): number | null {
    return this.s.exitCode;
  }
  get currentStep(): string | null {
    return this.s.step;
  }
  get stepsStarted(): number {
    return this.s.stepsStarted;
  }
  get findingsSeen(): number {
    return this.s.findings.size;
  }
  get warnings(): readonly string[] {
    return this.s.warnings;
  }
  get errors(): readonly string[] {
    return this.s.errors;
  }
  /** Events this build could not place (unknown kind or stage). */
  get ignored(): number {
    return this.s.ignored;
  }

  /** Every task reported so far, in the order each first appeared. */
  tasks(): LiveTask[] {
    return [...this.s.tasks.values()];
  }
  activeTasks(): LiveTask[] {
    return this.tasks().filter((task) => !task.done);
  }
  finishedTasks(): LiveTask[] {
    return this.tasks().filter((task) => task.done);
  }
  /** The newest `ACTIVITY_LIMIT` log lines, oldest first. */
  get activity(): readonly ActivityEntry[] {
    return this.s.activity;
  }
  /** Log lines dropped to keep the log bounded. */
  get activityDropped(): number {
    return this.s.activityDropped;
  }

  rows(): string[] {
    return [...this.s.grid.keys()];
  }

  cells(): ProgressCell[][] {
    return this.rows().map((row) =>
      (this.s.grid.get(row) ?? []).map((state, index) => ({ row, stage: STAGES[index]!, state })),
    );
  }

  cell(row: string, stage: Stage): CellState {
    return this.s.grid.get(row)?.[STAGES.indexOf(stage)] ?? "na";
  }

  apply(event: RunEvent): RunProgress {
    if (event.run_id !== this.s.runId) return this.with({ ignored: this.s.ignored + 1 });
    const running: Partial<State> = this.s.phase === "pending" ? { phase: "running" } : {};
    const data = event.data ?? {};
    switch (event.kind) {
      case "run_started":
        return this.with(running);
      case "step_started": {
        const step = event.step_id ?? event.message ?? null;
        return this.with({
          ...running,
          step,
          stepsStarted: this.s.stepsStarted + 1,
          grid: new Map([...this.s.grid.keys()].map((row) => [row, freshRow(row)])),
          ...this.log(event, "step", step ? `Step ${step} started` : "Next step started", { verbose: false }),
        });
      }
      case "stage": {
        if (data.stage === undefined || data.stage === null) {
          // A tool's own phase ("resolving example.com"): it has no cell, but it is news.
          if (!event.message) return this.with({ ignored: this.s.ignored + 1 });
          return this.with({ ...running, ...this.log(event, "stage", event.message, { verbose: false }) });
        }
        if (!isStage(data.stage)) return this.with({ ignored: this.s.ignored + 1 });
        const grid = this.stage(event.provider ?? PIPELINE_ROW, data.stage);
        // The matrix already shows a pipeline stage; its words only add to the verbose log.
        return this.with({ ...running, grid, ...(event.message ? this.log(event, "stage", event.message, { verbose: true }) : {}) });
      }
      case "progress":
        return this.progress(event, running);
      case "provider_done": {
        if (!event.provider) return this.with({ ignored: this.s.ignored + 1 });
        const ok = data.ok !== false;
        return this.with({
          ...running,
          grid: this.providerDone(event.provider),
          ...this.log(event, "provider", event.message || (ok ? "finished" : "No details given."), { verbose: false, ok }),
        });
      }
      case "error":
        return this.with({
          ...running,
          grid: this.fail(event.provider ?? PIPELINE_ROW),
          errors: [...this.s.errors, RunProgress.describe(event)],
          ...this.log(event, "error", event.message || "No details given.", { verbose: false, ok: false }),
        });
      case "warning":
        return this.with({
          ...running,
          warnings: [...this.s.warnings, RunProgress.describe(event)],
          ...this.log(event, "warning", event.message || "No details given.", { verbose: false }),
        });
      case "finding": {
        const key = RunProgress.fingerprint(data);
        if (!key || this.s.findings.has(key)) return this.with(running);
        return this.with({ ...running, findings: new Set([...this.s.findings, key]) });
      }
      case "run_finished": {
        const exit = typeof data.exit_code === "number" && Number.isInteger(data.exit_code) ? data.exit_code : null;
        // A task still counting when the run ends will never finish: show it as stopped.
        const tasks = new Map(
          [...this.s.tasks].map(([key, task]) => [key, task.done ? task : { ...task, done: true, stopped: true }]),
        );
        return this.with({
          phase: exit === 3 ? "failed" : "finished",
          exitCode: exit,
          grid: this.mapGrid((state) => (state === "running" ? "done" : state)),
          tasks,
        });
      }
      default:
        return this.with({ ignored: this.s.ignored + 1 });
    }
  }

  /** Fold one `progress` event into its task. A malformed one is counted as ignored. */
  private progress(event: RunEvent, running: Partial<State>): RunProgress {
    const data = event.data ?? {};
    const name = typeof data.task === "string" && data.task ? clip(data.task) : null;
    const current = finiteNumber(data.current);
    if (name === null || current === null) return this.with({ ignored: this.s.ignored + 1 });
    const key = JSON.stringify([event.step_id ?? null, event.provider ?? null, name]);
    const before = this.s.tasks.get(key);
    const totalValue = finiteNumber(data.total);
    const total = totalValue !== null && totalValue > 0 ? totalValue : null;
    const given = finiteNumber(data.percent);
    const done = data.done === true;
    let percent = given !== null ? Math.min(Math.max(given, 0), 100) : total !== null ? Math.min((current / total) * 100, 100) : null;
    if (done && percent === null) percent = 100;
    const item = typeof data.item === "string" && data.item ? clip(data.item) : null;
    const message = event.message ? clip(event.message) : "";
    const task: LiveTask = {
      key,
      task: name,
      stepId: event.step_id ?? null,
      provider: event.provider ?? null,
      current,
      total,
      unit: typeof data.unit === "string" ? clip(data.unit) : "",
      // Keep the last named item while updates arrive without one.
      item: item ?? (done ? null : (before?.item ?? null)),
      percent,
      done,
      stopped: done && message === "stopped",
      message,
      updated: event.ts ?? null,
    };
    const tasks = new Map(this.s.tasks);
    if (before?.done && !done) tasks.delete(key); // Restarted: move it to the end like a new task.
    tasks.set(key, task);
    const finished = done && !before?.done;
    const summary = `${name}: ${taskCounts(task)}${task.stopped ? ", stopped" : ""}${message && message !== "stopped" ? ` (${message})` : ""}`;
    return this.with({
      ...running,
      tasks,
      ...(finished ? this.log(event, "task", summary, { verbose: true, ok: !task.stopped, withDetails: false }) : {}),
    });
  }

  /** A patch that appends one line to the activity log, dropping the oldest past the limit. */
  private log(
    event: RunEvent,
    kind: ActivityKind,
    text: string,
    options: { verbose: boolean; ok?: boolean; withDetails?: boolean },
  ): Pick<State, "activity" | "activityDropped" | "seq"> {
    const seq = this.s.seq + 1;
    const entry: ActivityEntry = {
      seq,
      ts: event.ts ?? null,
      kind,
      text: clip(text),
      stepId: event.step_id ?? null,
      provider: event.provider ?? null,
      details: options.withDetails === false ? [] : details(event.data ?? {}),
      verbose: options.verbose,
      ok: options.ok ?? true,
    };
    const all = [...this.s.activity, entry];
    const over = Math.max(0, all.length - ACTIVITY_LIMIT);
    return { activity: over ? all.slice(over) : all, activityDropped: this.s.activityDropped + over, seq };
  }

  private with(patch: Partial<State>): RunProgress {
    return new RunProgress({ ...this.s, ...patch });
  }

  private mapGrid(fn: (state: CellState, row: string, index: number) => CellState): Grid {
    return new Map(
      [...this.s.grid.entries()].map(([row, cells]) => [row, cells.map((state, index) => fn(state, row, index))]),
    );
  }

  /** Mark `stage` running in `row` and every earlier stage of that row done. */
  private stage(row: string, stage: Stage): Grid {
    const grid = new Map(this.s.grid);
    if (!grid.has(row)) grid.set(row, freshRow(row));
    const at = STAGES.indexOf(stage);
    const finishEarlier = (cells: readonly CellState[], upTo: number) =>
      cells.map((state, index) => (index < upTo && (state === "idle" || state === "running") ? "done" : state));

    let cells = finishEarlier(grid.get(row)!, at);
    cells = cells.map((state, index) => (index === at && state !== "failed" ? "running" : state));
    grid.set(row, cells);

    if (row !== PIPELINE_ROW) {
      // A provider working means the shared stages before it are over.
      grid.set(PIPELINE_ROW, finishEarlier(grid.get(PIPELINE_ROW)!, at));
    } else {
      // A shared stage after the providers' stages means every provider has finished them.
      for (const [other, otherCells] of grid) {
        if (other !== PIPELINE_ROW) grid.set(other, finishEarlier(otherCells, at));
      }
    }
    return grid;
  }

  private providerDone(row: string): Grid {
    const grid = new Map(this.s.grid);
    const cells = grid.get(row) ?? freshRow(row);
    grid.set(
      row,
      cells.map((state) => (state === "idle" || state === "running" ? "done" : state)),
    );
    return grid;
  }

  /** Mark the row's running cell failed, or its next waiting cell if nothing is running. */
  private fail(row: string): Grid {
    const grid = new Map(this.s.grid);
    const cells = [...(grid.get(row) ?? freshRow(row))];
    let index = cells.indexOf("running");
    if (index < 0) index = cells.indexOf("idle");
    if (index >= 0) {
      cells[index] = "failed";
      for (let later = index + 1; later < cells.length; later += 1) {
        if (cells[later] === "idle") cells[later] = "skipped";
      }
    }
    grid.set(row, cells);
    return grid;
  }

  private static describe(event: RunEvent): string {
    const where = [event.step_id, event.provider].filter(Boolean).join(", ");
    const text = event.message || "No details given.";
    return where ? `${where}: ${text}` : text;
  }

  private static fingerprint(data: Record<string, unknown>): string | null {
    const finding = data.finding;
    if (typeof finding === "object" && finding !== null) {
      const value = (finding as Record<string, unknown>).fingerprint;
      if (typeof value === "string") return value;
    }
    return typeof data.fingerprint === "string" ? data.fingerprint : null;
  }
}
