import { describe, expect, it } from "vitest";

import type { RunEvent } from "@/api/contract";
import { LEDGER, RUN_WORKFLOW, WORKFLOW_EVENTS } from "@/mocks/fixtures";

import { PIPELINE_ROW, RunProgress, STAGES, type CellState } from "./progress";

function ev(kind: RunEvent["kind"], extra: Partial<RunEvent> = {}): RunEvent {
  return { run_id: "r-1", kind, ...extra };
}

function row(progress: RunProgress, name: string): CellState[] {
  return STAGES.map((stage) => progress.cell(name, stage));
}

describe("RunProgress", () => {
  it("starts with only the pipeline row, nothing running", () => {
    const progress = RunProgress.empty("r-1");
    expect(progress.rows()).toEqual([PIPELINE_ROW]);
    expect(row(progress, PIPELINE_ROW)).toEqual(["idle", "idle", "na", "na", "na", "idle", "idle"]);
    expect(progress.phase).toBe("pending");
  });

  it("folds the recorded workflow into the exact final matrix", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS);
    expect(progress.rows()).toEqual([PIPELINE_ROW, "anthropic", "openai"]);
    expect(row(progress, PIPELINE_ROW)).toEqual(["done", "done", "na", "na", "na", "done", "done"]);
    expect(row(progress, "anthropic")).toEqual(["na", "na", "done", "done", "done", "na", "na"]);
    expect(row(progress, "openai")).toEqual(["na", "na", "failed", "skipped", "skipped", "na", "na"]);
    expect(progress.phase).toBe("finished");
    expect(progress.exitCode).toBe(1);
    expect(progress.stepsStarted).toBe(2);
    expect(progress.currentStep).toBe("tls");
    expect(progress.errors).toEqual(["tls, openai: Rate limited after 2 retries"]);
    expect(progress.warnings).toHaveLength(1);
    expect(progress.ignored).toBe(0);
  });

  it("counts each finding once even when the event repeats", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS);
    expect(progress.findingsSeen).toBe(3);
  });

  it("shows the middle of a run: a provider in its blind pass", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 6));
    expect(progress.phase).toBe("running");
    expect(row(progress, PIPELINE_ROW).slice(0, 2)).toEqual(["done", "done"]);
    expect(progress.cell("anthropic", "B")).toBe("running");
    expect(progress.cell("openai", "B")).toBe("running");
  });

  it("clears the matrix when the next workflow step starts", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 16));
    expect(progress.currentStep).toBe("tls");
    expect(row(progress, "anthropic")).toEqual(["na", "na", "idle", "idle", "idle", "na", "na"]);
  });

  it("copes with out-of-order stages for one provider", () => {
    const progress = RunProgress.from("r-1", [
      ev("stage", { provider: "p", data: { stage: "R" } }),
      ev("stage", { provider: "p", data: { stage: "B" } }),
    ]);
    // The late B shows as running and R, already reported, never falls back to waiting.
    expect(progress.cell("p", "B")).toBe("running");
    expect(progress.cell("p", "R")).not.toBe("idle");
  });

  it("marks running cells done at run_finished and reads the exit code", () => {
    const progress = RunProgress.from("r-1", [ev("stage", { data: { stage: "D" } }), ev("run_finished", { data: { exit_code: 0 } })]);
    expect(progress.cell(PIPELINE_ROW, "D")).toBe("done");
    expect(progress.phase).toBe("finished");
    expect(progress.exitCode).toBe(0);
  });

  it("treats exit code 3 as a failed run", () => {
    const progress = RunProgress.from("r-1", [ev("run_finished", { data: { exit_code: 3 } })]);
    expect(progress.phase).toBe("failed");
  });

  it.each([{ exit_code: "1" }, { exit_code: 1.5 }, {}, { exit_code: null }])(
    "keeps exitCode null for %j",
    (data) => {
      expect(RunProgress.from("r-1", [ev("run_finished", { data })]).exitCode).toBeNull();
    },
  );

  it("shows a deterministic-only run as one row", () => {
    const progress = RunProgress.from("r-1", [
      ev("run_started"),
      ev("stage", { data: { stage: "D" } }),
      ev("stage", { data: { stage: "O" } }),
      ev("run_finished", { data: { exit_code: 0 } }),
    ]);
    expect(progress.rows()).toEqual([PIPELINE_ROW]);
    expect(row(progress, PIPELINE_ROW)).toEqual(["done", "done", "na", "na", "na", "done", "done"]);
  });

  it("ignores unknown kinds, unknown stages and other runs' events, and counts them", () => {
    const progress = RunProgress.from("r-1", [
      ev("stage", { data: { stage: "Z" } }),
      ev("stage", { data: {} }),
      { ...ev("stage", { data: { stage: "D" } }), run_id: "r-2" },
      { ...ev("run_started"), kind: "brand_new" as RunEvent["kind"] },
      ev("provider_done"),
    ]);
    expect(progress.ignored).toBe(5);
    expect(row(progress, PIPELINE_ROW)).toEqual(["idle", "idle", "na", "na", "na", "idle", "idle"]);
  });

  it("records an error without a provider against the pipeline row", () => {
    const progress = RunProgress.from("r-1", [
      ev("stage", { data: { stage: "D" } }),
      ev("error", { message: "nmap is not installed" }),
    ]);
    expect(progress.cell(PIPELINE_ROW, "D")).toBe("failed");
    expect(progress.cell(PIPELINE_ROW, "Q")).toBe("skipped");
    expect(progress.errors).toEqual(["nmap is not installed"]);
  });

  it("says 'No details given.' for an error without a message", () => {
    expect(RunProgress.from("r-1", [ev("error")]).errors).toEqual(["No details given."]);
  });

  it("is immutable", () => {
    const before = RunProgress.empty("r-1");
    const after = before.apply(ev("stage", { data: { stage: "D" } }));
    expect(before.cell(PIPELINE_ROW, "D")).toBe("idle");
    expect(after.cell(PIPELINE_ROW, "D")).toBe("running");
  });

  it("accepts a finding event with a bare fingerprint and ignores one without", () => {
    const progress = RunProgress.from("r-1", [
      ev("finding", { data: { fingerprint: "abc" } }),
      ev("finding", { data: { finding: LEDGER[0] } }),
      ev("finding", { data: { finding: "not an object" } }),
      ev("finding", {}),
    ]);
    expect(progress.findingsSeen).toBe(2);
  });

  it("handles 2000 events quickly", () => {
    const events = Array.from({ length: 2000 }, (_, i) =>
      ev("stage", { provider: `p${i % 7}`, data: { stage: STAGES[i % 7] } }),
    );
    const started = performance.now();
    RunProgress.from("r-1", events);
    expect(performance.now() - started).toBeLessThan(1000);
  });
});
