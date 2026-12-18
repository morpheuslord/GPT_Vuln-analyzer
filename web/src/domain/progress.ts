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
      case "step_started":
        return this.with({
          ...running,
          step: event.step_id ?? event.message ?? null,
          stepsStarted: this.s.stepsStarted + 1,
          grid: new Map([...this.s.grid.keys()].map((row) => [row, freshRow(row)])),
        });
      case "stage":
        if (!isStage(data.stage)) return this.with({ ignored: this.s.ignored + 1 });
        return this.with({ ...running, grid: this.stage(event.provider ?? PIPELINE_ROW, data.stage) });
      case "provider_done":
        if (!event.provider) return this.with({ ignored: this.s.ignored + 1 });
        return this.with({ ...running, grid: this.providerDone(event.provider) });
      case "error":
        return this.with({
          ...running,
          grid: this.fail(event.provider ?? PIPELINE_ROW),
          errors: [...this.s.errors, RunProgress.describe(event)],
        });
      case "warning":
        return this.with({ ...running, warnings: [...this.s.warnings, RunProgress.describe(event)] });
      case "finding": {
        const key = RunProgress.fingerprint(data);
        if (!key || this.s.findings.has(key)) return this.with(running);
        return this.with({ ...running, findings: new Set([...this.s.findings, key]) });
      }
      case "run_finished": {
        const exit = typeof data.exit_code === "number" && Number.isInteger(data.exit_code) ? data.exit_code : null;
        return this.with({
          phase: exit === 3 ? "failed" : "finished",
          exitCode: exit,
          grid: this.mapGrid((state) => (state === "running" ? "done" : state)),
        });
      }
      default:
        return this.with({ ignored: this.s.ignored + 1 });
    }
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
