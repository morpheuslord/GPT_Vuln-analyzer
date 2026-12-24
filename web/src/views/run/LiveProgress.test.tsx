import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it } from "vitest";

import type { RunEvent } from "@/api/contract";
import { AnnouncerProvider } from "@/app/announcer";
import { PreferencesProvider, PROGRESS_ACTIVITY_KEY, PROGRESS_VERBOSE_KEY } from "@/app/preferences";
import { ThemeController } from "@/app/ThemeController";
import { RunProgress } from "@/domain/progress";
import { RUN_WORKFLOW, WORKFLOW_EVENTS } from "@/mocks/fixtures";
import { expectNoAxeViolations } from "@/test/axe";

import { LiveProgress } from "./LiveProgress";
import { ProgressMatrix } from "./ProgressMatrix";

const MIDWAY = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS.slice(0, 14));
const FINAL = RunProgress.from(RUN_WORKFLOW, WORKFLOW_EVENTS);

function ev(kind: RunEvent["kind"], extra: Partial<RunEvent> = {}): RunEvent {
  return { run_id: "r-1", kind, ts: "2026-12-16T14:02:05Z", ...extra };
}

function Providers({ children }: { children: ReactNode }) {
  const theme = new ThemeController(document.createElement("html"), window.localStorage, null);
  return (
    <PreferencesProvider controller={theme}>
      <AnnouncerProvider>{children}</AnnouncerProvider>
    </PreferencesProvider>
  );
}

function show(progress: RunProgress, runFinished = false) {
  const view = render(
    <Providers>
      <LiveProgress progress={progress} runFinished={runFinished} />
    </Providers>,
  );
  return {
    ...view,
    update: (next: RunProgress) =>
      view.rerender(
        <Providers>
          <LiveProgress progress={next} runFinished={runFinished} />
        </Providers>,
      ),
  };
}

describe("LiveProgress", () => {
  it("draws a bar with values for a task whose total is known", () => {
    show(MIDWAY);
    const tasks = screen.getByRole("list", { name: "Tasks in progress" });
    const bar = within(tasks).getByRole("progressbar", { name: "batches" });
    expect(bar).toHaveAttribute("aria-valuenow", "50");
    expect(bar).toHaveAttribute("aria-valuemin", "0");
    expect(bar).toHaveAttribute("aria-valuemax", "100");
    expect(bar).toHaveAttribute("aria-valuetext", "1 of 2 batches, 50%");
    expect(bar.firstElementChild).toHaveStyle({ transform: "scaleX(0.5)" });
    expect(within(tasks).getByText("subs, Claude")).toBeInTheDocument();
    expect(within(tasks).getByText("1 of 2 batches, 50%")).toBeInTheDocument();
  });

  it("sweeps for an unknown total, formats bytes and names the current item", () => {
    const progress = RunProgress.from("r-1", [
      ev("progress", { data: { task: "nvd download", current: 1_572_864, total: null, unit: "bytes", item: "nvd", done: false } }),
    ]);
    show(progress);
    const bar = screen.getByRole("progressbar", { name: "nvd download" });
    expect(bar).not.toHaveAttribute("aria-valuenow");
    expect(bar).toHaveAttribute("aria-valuetext", "1.5 MB so far");
    expect(bar).toHaveAttribute("data-determinate", "false");
    // Less motion: the sweeping segment stands still.
    expect(bar.firstElementChild?.className).toContain("motion-reduce:animate-none");
    expect(bar.firstElementChild?.className).toContain("motion-safe:animate-indeterminate");
    expect(screen.getByText("nvd")).toBeInTheDocument();
  });

  it("folds finished tasks into one line that opens", async () => {
    const user = userEvent.setup();
    show(MIDWAY);
    expect(screen.getByText("1 task finished.")).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: "Show finished tasks" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("list", { name: "Finished tasks" })).toBeNull();
    await user.click(toggle);
    const list = screen.getByRole("list", { name: "Finished tasks" });
    expect(list).toHaveTextContent("hosts (subs): 3 of 3 hosts");
  });

  it("shows no task counting once the run is over, and says which stopped early", async () => {
    const user = userEvent.setup();
    const progress = RunProgress.from("r-1", [
      ev("progress", { data: { task: "hosts", current: 1, total: 3, unit: "hosts", done: false } }),
      ev("run_finished", { data: { exit_code: 0 } }),
    ]);
    show(progress);
    expect(screen.queryByRole("list", { name: "Tasks in progress" })).toBeNull();
    expect(screen.queryByText("Nothing is counting right now.")).toBeNull();
    expect(screen.getByText("1 task finished, 1 stopped early.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show finished tasks" }));
    expect(screen.getByText(", stopped early")).toBeInTheDocument();
  });

  it("treats tasks as over when the run's status says so", () => {
    show(MIDWAY, true);
    expect(screen.queryByRole("list", { name: "Tasks in progress" })).toBeNull();
    expect(screen.getByText("2 tasks finished, 1 stopped early.")).toBeInTheDocument();
  });

  it("keeps a timed activity log and hides routine lines until asked", async () => {
    const user = userEvent.setup();
    show(FINAL);
    const log = screen.getByRole("log", { name: "Activity" });
    expect(log).toHaveAttribute("aria-live", "off");
    expect(log).toHaveAttribute("tabindex", "0");
    expect(within(log).getByText("resolving example.com")).toBeInTheDocument();
    expect(within(log).getByText("Intel snapshots are 9 days old")).toBeInTheDocument();
    expect(within(log).getAllByText("Warning:", { exact: false })).toHaveLength(1);
    const time = log.querySelector("time");
    expect(time?.getAttribute("dateTime")).toMatch(/^2026-12-16T14:0/);
    expect(within(log).queryByText("subfinder: collecting")).toBeNull();
    expect(screen.getByText(/routine lines are hidden/)).toBeInTheDocument();

    await user.click(screen.getByRole("checkbox", { name: "Show every detail" }));
    expect(window.localStorage.getItem(PROGRESS_VERBOSE_KEY)).toBe("on");
    expect(within(log).getByText("subfinder: collecting")).toBeInTheDocument();
    expect(within(log).getByText("host: example.com")).toBeInTheDocument();
    expect(screen.queryByText(/routine lines are hidden/)).toBeNull();
  });

  it("hides the log when turned off and remembers that", async () => {
    const user = userEvent.setup();
    const first = show(FINAL);
    await user.click(screen.getByRole("checkbox", { name: "Show activity log" }));
    expect(screen.queryByRole("log")).toBeNull();
    expect(window.localStorage.getItem(PROGRESS_ACTIVITY_KEY)).toBe("off");
    first.unmount();

    show(FINAL);
    expect(screen.getByRole("checkbox", { name: "Show activity log" })).not.toBeChecked();
    expect(screen.queryByRole("log")).toBeNull();
  });

  it("says when a running run has nothing counting or logged yet", () => {
    show(RunProgress.from("r-1", [ev("run_started")]));
    expect(screen.getByText("Nothing is counting right now.")).toBeInTheDocument();
    expect(screen.getByText("Nothing logged yet.")).toBeInTheDocument();
  });

  it("draws nothing for a finished run that reported no tasks or lines", () => {
    const { container } = show(RunProgress.from("r-1", [ev("run_finished", { data: { exit_code: 0 } })]));
    expect(container.querySelector("[data-testid=live-progress]")).toBeNull();
  });

  it("keeps the matrix mounted, open or folded, when the run ends", () => {
    const start = RunProgress.from("r-1", [ev("run_started")]);
    const frame = (progress: RunProgress) => (
      <Providers>
        <LiveProgress progress={progress}>
          <ProgressMatrix progress={progress} />
        </LiveProgress>
      </Providers>
    );
    const view = render(frame(start));
    const table = view.container.querySelector("table");
    view.rerender(frame(start.apply(ev("run_finished", { data: { exit_code: 0 } }))));
    expect(view.container.querySelector("table")).toBe(table);
    expect(screen.getByTestId("announcer-polite").textContent?.trim()).toBe("The run finished.");
    // A run that logged nothing has no activity half, but the frame still holds the matrix.
    expect(screen.getByRole("button", { name: "Show progress" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Activity" })).toBeNull();
  });

  it("renders hostile task names, items and messages as plain text", () => {
    const evil = '<img src=x onerror="alert(1)">';
    const progress = RunProgress.from("r-1", [
      ev("progress", { provider: evil, data: { task: evil, current: 1, total: 2, unit: "hosts", item: "<script>alert(2)</script>" } }),
      ev("stage", { message: `<b>${evil}</b>`, data: { host: evil } }),
      ev("warning", { message: "<iframe src=javascript:alert(3)>" }),
    ]);
    const { container } = show(progress);
    expect(container.querySelector("img, script, iframe, b")).toBeNull();
    expect(screen.getAllByText(evil, { exact: false }).length).toBeGreaterThan(0);
    expect(screen.getByText("<script>alert(2)</script>")).toBeInTheDocument();
  });

  it("announces an error at once and a finished task politely", () => {
    const start = RunProgress.from("r-1", [ev("run_started")]);
    const view = show(start);
    const failed = start.apply(ev("error", { provider: "openai", message: "Rate limited" }));
    view.update(failed);
    expect(screen.getAllByRole("alert", { hidden: true }).some((node) => node.textContent?.includes("Error: Rate limited"))).toBe(true);

    const second = RunProgress.from("r-2", [ev("run_started", { run_id: "r-2" })]);
    const other = show(second);
    other.update(second.apply(ev("progress", { run_id: "r-2", data: { task: "hosts", current: 3, total: 3, unit: "hosts", done: true } })));
    expect(
      screen.getAllByTestId("announcer-polite").some((node) => node.textContent?.includes("Finished hosts: 3 of 3 hosts.")),
    ).toBe(true);
  });

  it("has no axe violations, running or finished, with every detail on", async () => {
    window.localStorage.setItem(PROGRESS_VERBOSE_KEY, "on");
    const { container, unmount } = show(MIDWAY);
    await expectNoAxeViolations(container);
    unmount();
    const user = userEvent.setup();
    const done = show(FINAL);
    await user.click(screen.getByRole("button", { name: "Show finished tasks" }));
    await expectNoAxeViolations(done.container);
  });
});
