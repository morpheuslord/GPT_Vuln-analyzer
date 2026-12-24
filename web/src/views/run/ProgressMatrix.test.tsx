import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { RunEvent } from "@/api/contract";
import { AnnouncerProvider } from "@/app/announcer";
import { RunProgress } from "@/domain/progress";
import { RUN_WORKFLOW, WORKFLOW_EVENTS } from "@/mocks/fixtures";
import { expectNoAxeViolations } from "@/test/axe";

import { ProgressMatrix } from "./ProgressMatrix";

const MIDWAY = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 14));
const FINAL = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS);

function show(progress: RunProgress, runFinished = false) {
  return render(
    <AnnouncerProvider>
      <ProgressMatrix progress={progress} runFinished={runFinished} />
    </AnnouncerProvider>,
  );
}

function cellText(row: string, stage: string): string {
  return screen.getByTestId(`cell-${row}-${stage}`).textContent ?? "";
}

describe("ProgressMatrix", () => {
  it("shows a running run as a table of stages by provider", () => {
    show(MIDWAY);
    const table = screen.getByRole("table", { name: "Progress by stage and provider" });
    const headers = within(table).getAllByRole("rowheader").map((cell) => cell.textContent);
    expect(headers).toEqual(["Pipeline", "Claude", "OpenAI"]);
    // Browsers read this header as "B, Blind analysis"; jsdom's name computation puts a space
    // between the <abbr> and the hidden text, so allow either spacing before the comma.
    expect(within(table).getByRole("columnheader", { name: /^B\s*, Blind analysis$/ })).toBeInTheDocument();
    expect(cellText("pipeline", "D")).toBe("done");
    expect(cellText("claude", "R")).toBe("running");
    expect(cellText("claude", "V")).toBe("not started");
    // Providers do not run the deterministic stage; the cell says so instead of staying blank.
    expect(cellText("claude", "D")).toBe("does not apply");
    expect(screen.getByText(/Running, 0 findings reported/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Show progress" })).toBeNull();
  });

  it("tells the pipeline's stages from the models' by shape, and leaves stages that do not apply empty", () => {
    show(MIDWAY);
    const mark = (row: string, stage: string) => screen.getByTestId(`cell-${row}-${stage}`).querySelector("svg");
    expect(mark("pipeline", "D")).toHaveAttribute("data-shape", "square");
    expect(mark("claude", "R")).toHaveAttribute("data-shape", "round");
    expect(mark("claude", "R")).toHaveAttribute("data-state", "running");
    expect(mark("claude", "D")).toBeNull();
  });

  it("folds a finished run into one line that can open again", async () => {
    const user = userEvent.setup();
    show(FINAL);
    expect(screen.getByText("Finished, exit code 1, 3 findings reported, 1 error, 2 steps.")).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: "Show progress" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("table")).toBeNull();

    await user.click(toggle);
    expect(screen.getByRole("button", { name: "Hide progress" })).toHaveAttribute("aria-expanded", "true");
    expect(cellText("openai", "B")).toBe("failed");
    expect(cellText("openai", "R")).toBe("skipped");
    expect(cellText("claude", "V")).toBe("done");
  });

  it("lists errors and warnings as text", () => {
    show(FINAL);
    expect(screen.getByText("tls, openai: Rate limited after 2 retries")).toBeInTheDocument();
    expect(screen.getByText(/Intel snapshots are 9 days old/)).toBeInTheDocument();
  });

  it("folds when the run's status says it is over, even without run_finished", () => {
    show(MIDWAY, true);
    expect(screen.getByRole("button", { name: "Show progress" })).toBeInTheDocument();
  });

  it("announces the end of the run", () => {
    const view = show(MIDWAY);
    view.rerender(
      <AnnouncerProvider>
        <ProgressMatrix progress={FINAL} />
      </AnnouncerProvider>,
    );
    expect(screen.getByTestId("announcer-polite").textContent?.trim()).toBe("The run finished.");
  });

  it("announces a failed run assertively", () => {
    const failed = RunProgress.from("r-1", [
      { run_id: "r-1", kind: "run_started" },
      { run_id: "r-1", kind: "run_finished", data: { exit_code: 3 } },
    ] as RunEvent[]);
    const view = show(RunProgress.from("r-1", [{ run_id: "r-1", kind: "run_started" } as RunEvent]));
    view.rerender(
      <AnnouncerProvider>
        <ProgressMatrix progress={failed} />
      </AnnouncerProvider>,
    );
    expect(screen.getAllByRole("alert", { hidden: true }).some((node) => node.textContent?.includes("The run failed."))).toBe(true);
    expect(screen.getByText(/^Failed, exit code 3/)).toBeInTheDocument();
  });

  it("renders hostile provider names and messages as plain text", () => {
    const evil = '<img src=x onerror="alert(1)">';
    const progress = RunProgress.from("r-1", [
      { run_id: "r-1", kind: "stage", provider: evil, data: { stage: "B" } },
      { run_id: "r-1", kind: "error", provider: evil, message: "<script>alert(2)</script>" },
    ] as RunEvent[]);
    const { container } = show(progress);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getAllByText(evil, { exact: false }).length).toBeGreaterThan(0);
  });

  it("has no axe violations, open or folded", async () => {
    const { container, unmount } = show(MIDWAY);
    await expectNoAxeViolations(container);
    unmount();
    const folded = show(FINAL);
    await expectNoAxeViolations(folded.container);
  });
});
