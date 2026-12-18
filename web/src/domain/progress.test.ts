import { describe, expect, it } from "vitest";

import type { RunEvent } from "@/api/contract";
import { LEDGER, RUN_WORKFLOW, WORKFLOW_EVENTS } from "@/mocks/fixtures";

import { ACTIVITY_LIMIT, humanCount, PIPELINE_ROW, RunProgress, STAGES, taskCounts, type CellState } from "./progress";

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
    expect(progress.rows()).toEqual([PIPELINE_ROW, "claude", "openai"]);
    expect(row(progress, PIPELINE_ROW)).toEqual(["done", "done", "na", "na", "na", "done", "done"]);
    expect(row(progress, "claude")).toEqual(["na", "na", "done", "done", "done", "na", "na"]);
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
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 11));
    expect(progress.phase).toBe("running");
    expect(row(progress, PIPELINE_ROW).slice(0, 2)).toEqual(["done", "done"]);
    expect(progress.cell("claude", "B")).toBe("running");
    expect(progress.cell("openai", "B")).toBe("running");
  });

  it("clears the matrix when the next workflow step starts", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 23));
    expect(progress.currentStep).toBe("tls");
    expect(row(progress, "claude")).toEqual(["na", "na", "idle", "idle", "idle", "na", "na"]);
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

function prog(task: string, current: number, total: number | null, extra: Partial<RunEvent> & { data?: Record<string, unknown> } = {}): RunEvent {
  const { data, ...rest } = extra;
  return ev("progress", { ...rest, data: { task, current, total, unit: "hosts", item: null, done: false, percent: null, ...data } });
}

describe("RunProgress live tasks and activity", () => {
  it("places every recorded event: tool phases and progress are not ignored", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS);
    expect(progress.ignored).toBe(0);
    expect(progress.tasks().map((task) => [task.task, task.provider, task.done])).toEqual([
      ["hosts", null, true],
      ["batches", "claude", true],
      ["nvd download", null, true],
    ]);
    expect(progress.activeTasks()).toEqual([]);
  });

  it("shows a task counting in the middle of a run", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 14));
    const [batches] = progress.activeTasks();
    expect(batches).toMatchObject({ task: "batches", stepId: "subs", provider: "claude", current: 1, total: 2, percent: 50, done: false });
    expect(progress.finishedTasks().map((task) => task.task)).toEqual(["hosts"]);
  });

  it("keeps the last item while later updates name none, and clears it when done", () => {
    let progress = RunProgress.from("r-1", [prog("hosts", 1, 3, { data: { item: "a.example.com" } }), prog("hosts", 2, 3)]);
    expect(progress.activeTasks()[0]!.item).toBe("a.example.com");
    progress = progress.apply(prog("hosts", 3, 3, { data: { done: true } }));
    expect(progress.finishedTasks()[0]!.item).toBeNull();
  });

  it("treats an unknown total as indeterminate and a finished one as 100%", () => {
    let progress = RunProgress.from("r-1", [prog("records", 40, null, { data: { unit: "records" } })]);
    expect(progress.activeTasks()[0]).toMatchObject({ total: null, percent: null });
    progress = progress.apply(prog("records", 90, null, { data: { unit: "records", done: true } }));
    expect(progress.finishedTasks()[0]).toMatchObject({ current: 90, percent: 100, stopped: false });
  });

  it("works out the share when the server leaves percent out, and clamps it", () => {
    const progress = RunProgress.from("r-1", [
      prog("a", 1, 4, { data: { percent: undefined } }),
      prog("b", 9, 3, { data: { percent: 250 } }),
    ]);
    expect(progress.tasks().map((task) => task.percent)).toEqual([25, 100]);
  });

  it("keys a task by step and provider, so the same name twice is two tasks", () => {
    const progress = RunProgress.from("r-1", [
      prog("batches", 1, 2, { provider: "claude" }),
      prog("batches", 1, 4, { provider: "openai" }),
      prog("batches", 1, 4, { provider: "openai", step_id: "tls" }),
      prog("batches", 2, 2, { provider: "claude" }),
    ]);
    expect(progress.tasks()).toHaveLength(3);
    expect(progress.tasks()[0]).toMatchObject({ provider: "claude", current: 2 });
  });

  it("marks a task that ended with 'stopped' as stopped", () => {
    const progress = RunProgress.from("r-1", [prog("hosts", 1, 3, { message: "stopped", data: { done: true } })]);
    expect(progress.finishedTasks()[0]!.stopped).toBe(true);
    expect(progress.activity.at(-1)!.text).toBe("hosts: 1 of 3 hosts, stopped");
  });

  it("stops tasks still counting when the run finishes", () => {
    const progress = RunProgress.from("r-1", [prog("hosts", 1, 3), ev("run_finished", { data: { exit_code: 0 } })]);
    expect(progress.activeTasks()).toEqual([]);
    expect(progress.finishedTasks()[0]).toMatchObject({ done: true, stopped: true });
  });

  it("ignores and counts progress events it cannot read", () => {
    const progress = RunProgress.from("r-1", [
      ev("progress", { data: { current: 1 } }),
      ev("progress", { data: { task: "hosts", current: "1" } }),
      ev("progress", { data: { task: "", current: 1 } }),
      ev("progress", {}),
    ]);
    expect(progress.ignored).toBe(4);
    expect(progress.tasks()).toEqual([]);
  });

  it("logs tool phases, provider results, warnings and errors; routine lines are marked verbose", () => {
    const progress = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS);
    const plain = progress.activity.filter((entry) => !entry.verbose).map((entry) => `${entry.kind} ${entry.text}`);
    expect(plain).toEqual([
      "step Step subs started",
      "stage resolving example.com",
      "stage subfinder: analysing what was collected",
      "provider finished",
      "provider finished",
      "step Step tls started",
      "stage nvd: downloading",
      "error Rate limited after 2 retries",
      "provider finished",
      "warning Intel snapshots are 9 days old",
    ]);
    const verbose = progress.activity.filter((entry) => entry.verbose).map((entry) => entry.text);
    expect(verbose).toContain("subfinder: collecting");
    expect(verbose).toContain("hosts: 3 of 3 hosts");
    expect(verbose).toContain("nvd download: 2.0 MB of 2.0 MB");
    expect(progress.activity.find((entry) => entry.text === "resolving example.com")).toMatchObject({
      stepId: "subs",
      details: ["host: example.com"],
      ts: expect.any(String),
    });
  });

  it("marks a failed provider result and gives it words", () => {
    const progress = RunProgress.from("r-1", [ev("provider_done", { provider: "p", data: { ok: false } })]);
    expect(progress.activity[0]).toMatchObject({ kind: "provider", ok: false, text: "No details given." });
  });

  it("bounds the activity log and counts what it dropped", () => {
    const events = Array.from({ length: ACTIVITY_LIMIT + 25 }, (_, i) => ev("stage", { message: `phase ${i}` }));
    const progress = RunProgress.from("r-1", events);
    expect(progress.activity).toHaveLength(ACTIVITY_LIMIT);
    expect(progress.activityDropped).toBe(25);
    expect(progress.activity[0]!.text).toBe("phase 25");
    expect(progress.ignored).toBe(0);
  });

  it("cuts very long text and keeps only flat details", () => {
    const progress = RunProgress.from("r-1", [
      ev("stage", { message: "x".repeat(5000), data: { nested: { a: 1 }, list: [1], count: 3, ok: true } }),
    ]);
    const entry = progress.activity[0]!;
    expect(entry.text.length).toBeLessThanOrEqual(501);
    expect(entry.details).toEqual(["count: 3", "ok: true"]);
  });
});

describe("humanCount and taskCounts", () => {
  it.each([
    [512, "bytes", "512 B"],
    [2048, "bytes", "2.0 KB"],
    [3_400_000, "bytes", "3.2 MB"],
    [5 * 1024 ** 4, "bytes", "5120.0 GB"],
    [12, "hosts", "12 hosts"],
    [3, "", "3"],
  ])("formats %d %s as %s", (value, unit, expected) => {
    expect(humanCount(value, unit)).toBe(expected);
  });

  it("says 'of' only when the total is known", () => {
    expect(taskCounts({ current: 2, total: 3, unit: "hosts" })).toBe("2 of 3 hosts");
    expect(taskCounts({ current: 2, total: null, unit: "hosts" })).toBe("2 hosts");
    expect(taskCounts({ current: 1024, total: 4096, unit: "bytes" })).toBe("1.0 KB of 4.0 KB");
  });
});
