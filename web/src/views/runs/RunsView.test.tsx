import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import type { RunStatus } from "@/api/contract";
import { RUN_FAILED, RUN_WORKFLOW, RUNS } from "@/mocks/fixtures";
import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function bodyRows() {
  const table = screen.getByRole("table", { name: "Runs, newest first" });
  return within(table).getAllByRole("row").slice(1);
}

describe("RunsView", () => {
  it("lists every run with its state, counts and a link", async () => {
    renderRoute("/");
    await screen.findByRole("link", { name: "external-attack-surface" });
    expect(bodyRows()).toHaveLength(RUNS.length);
    const link = screen.getByRole("link", { name: "external-attack-surface" });
    expect(link).toHaveAttribute("href", `#/runs/${RUN_WORKFLOW}`);
    const row = link.closest("tr")!;
    expect(within(row).getByText("Workflow")).toBeInTheDocument();
    expect(within(row).getByText("Finished")).toBeInTheDocument();
    expect(within(row).getByRole("list", { name: "Findings by state" })).toBeInTheDocument();
    expect(within(row).getByRole("img", { name: "Conflict, needs review" })).toBeInTheDocument();
  });

  it("shows a failed run's reason as text", async () => {
    renderRoute("/");
    const link = await screen.findByRole("link", { name: "daily-cloudtrail" });
    expect(link).toHaveAttribute("href", `#/runs/${RUN_FAILED}`);
    const row = link.closest("tr")!;
    expect(row).toHaveTextContent("Failed");
    expect(row).toHaveTextContent("The S3 source needs an MFA code.");
  });

  it("filters by state and kind through the API", async () => {
    const { user } = renderRoute("/");
    await screen.findByRole("link", { name: "external-attack-surface" });
    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "running");
    await waitFor(() => expect(bodyRows()).toHaveLength(1));
    expect(screen.getByRole("link", { name: "tls" })).toBeInTheDocument();

    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "");
    await user.selectOptions(screen.getByRole("combobox", { name: "Kind" }), "workflow");
    await waitFor(() => expect(bodyRows()).toHaveLength(2));
  });

  it("says when filters match nothing", async () => {
    const { user } = renderRoute("/");
    await screen.findByRole("link", { name: "external-attack-surface" });
    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "queued");
    expect(await screen.findByText("No runs match these filters.")).toBeInTheDocument();
  });

  it("invites a first launch when there are no runs", async () => {
    server.use(http.get("*/runs", () => HttpResponse.json([])));
    renderRoute("/");
    expect(await screen.findByText("No runs yet.")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Launch a run" }).length).toBeGreaterThan(0);
  });

  it("loads older runs on request", async () => {
    const many: RunStatus[] = Array.from({ length: 120 }, (_, index) => ({
      ...RUNS[2]!,
      run_id: `r-${String(index).padStart(8, "0")}`,
      name: `scan-${index}`,
    }));
    const limits: number[] = [];
    server.use(
      http.get("*/runs", ({ request }) => {
        const limit = Number(new URL(request.url).searchParams.get("limit"));
        // The command palette asks for 200 when it opens; only count this page's requests.
        if (limit !== 200) limits.push(limit);
        return HttpResponse.json(many.slice(0, limit));
      }),
    );
    const { user } = renderRoute("/");
    await screen.findByRole("link", { name: "scan-0" });
    expect(bodyRows()).toHaveLength(50);
    await user.click(screen.getByRole("button", { name: "Show older runs" }));
    await waitFor(() => expect(bodyRows()).toHaveLength(100));
    expect(limits).toEqual([50, 100]);
  });

  it("explains an auth error with a way to fix it", async () => {
    server.use(http.get("*/runs", () => HttpResponse.json({ code: "unauthorized", detail: "Token required." }, { status: 401 })));
    renderRoute("/");
    const alert = await screen.findByText("Token required.");
    expect(alert.closest("[role=alert]")).toHaveTextContent("This server needs an API token.");
  });

  it("renders hostile run names as text", async () => {
    server.use(
      http.get("*/runs", () =>
        HttpResponse.json([{ ...RUNS[1]!, name: '<img src=x onerror="alert(1)">', run_id: "r-00000001" }]),
      ),
    );
    const { container } = renderRoute("/");
    await screen.findByText('<img src=x onerror="alert(1)">');
    expect(container.querySelector("main img")).toBeNull();
  });

  it("has no axe violations", async () => {
    const { container } = renderRoute("/");
    await screen.findByRole("link", { name: "external-attack-surface" });
    await expectNoAxeViolations(container);
  });
});
