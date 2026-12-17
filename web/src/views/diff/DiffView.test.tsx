import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { RUN_LLM_OFF, RUN_WORKFLOW, RUNS } from "@/mocks/fixtures";
import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function group(name: string) {
  return screen.getByRole("region", { name: new RegExp(`^${name} \\(`) });
}

describe("DiffView", () => {
  it("compares the newest finished run by default, new first", async () => {
    renderRoute("/diff");
    await waitFor(() => expect(group("New")).toHaveTextContent("(2)"));
    expect(screen.getByRole("combobox", { name: "Run" })).toHaveValue(RUN_WORKFLOW);
    const names = within(screen.getByRole("main")).getAllByRole("heading", { level: 2 }).map((heading) => heading.textContent);
    expect(names).toEqual(["New (2)", "Resolved (1)", "Unchanged (5)"]);
    expect(within(group("New")).getByRole("link", { name: /OpenSSH 8.2p1/ })).toHaveAttribute(
      "href",
      `#/runs/${RUN_WORKFLOW}?f=a91d3e55c0b7f821`,
    );
  });

  it("does not link resolved findings into a run that no longer has them", async () => {
    renderRoute("/diff");
    await waitFor(() => expect(group("Resolved")).toHaveTextContent("Missing Strict-Transport-Security header"));
    expect(within(group("Resolved")).queryByRole("link")).toBeNull();
  });

  it("keeps unchanged findings folded until asked", async () => {
    const { user } = renderRoute("/diff");
    await waitFor(() => expect(group("Unchanged")).toHaveTextContent("(5)"));
    const toggle = within(group("Unchanged")).getByRole("button", { name: "Show unchanged" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(within(group("Unchanged")).queryByRole("list")).toBeNull();
    await user.click(toggle);
    expect(within(group("Unchanged")).getByRole("button", { name: "Hide unchanged" })).toHaveAttribute("aria-expanded", "true");
    expect(within(group("Unchanged")).getAllByRole("listitem")).toHaveLength(5);
  });

  it("follows the run picked in the address and in the picker", async () => {
    const { user, router } = renderRoute(`/diff?run=${RUN_LLM_OFF}`);
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Run" })).toHaveValue(RUN_LLM_OFF));
    await user.selectOptions(screen.getByRole("combobox", { name: "Run" }), RUN_WORKFLOW);
    await waitFor(() => expect(router.state.location.search).toBe(`?run=${RUN_WORKFLOW}`));
  });

  it("says when the address names a run that is not finished", async () => {
    renderRoute(`/diff?run=${RUNS[0]!.run_id}`);
    expect(await screen.findByText("That run is not finished or does not exist.")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Run" })).toBeInTheDocument();
  });

  it("calls a first run of a name what it is", async () => {
    server.use(http.get("*/runs", () => HttpResponse.json([RUNS[1]])));
    renderRoute("/diff");
    expect(await screen.findByText("First run of external-attack-surface: everything is new.")).toBeInTheDocument();
  });

  it("says when nothing changed", async () => {
    server.use(
      http.get("*/runs", () => HttpResponse.json([RUNS[1], { ...RUNS[1], run_id: "r-00000002", created: "2026-12-01T00:00:00Z" }])),
      http.get("*/runs/:runId/findings", ({ request }) => {
        const diff = new URL(request.url).searchParams.get("diff");
        return HttpResponse.json({ run_id: RUN_WORKFLOW, total: 0, limit: 100, next_offset: null, diff, items: [], hypotheses: [] });
      }),
    );
    renderRoute("/diff");
    expect(await screen.findByText("Nothing changed since the previous run.")).toBeInTheDocument();
  });

  it("keeps the picker usable when the comparison fails", async () => {
    server.use(
      http.get("*/runs/:runId/findings", () =>
        HttpResponse.json({ code: "internal_error", detail: "The findings database is locked." }, { status: 500 }),
      ),
    );
    renderRoute("/diff");
    expect(await screen.findByText("The findings database is locked.")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Run" })).toBeEnabled();
  });

  it("explains what to do before any run has finished", async () => {
    server.use(http.get("*/runs", () => HttpResponse.json([RUNS[0]])));
    renderRoute("/diff");
    expect(await screen.findByText("No finished runs yet.")).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Run" })).toBeNull();
  });

  it("has no axe violations", async () => {
    const { container } = renderRoute("/diff");
    await waitFor(() => expect(group("New")).toHaveTextContent("(2)"));
    await expectNoAxeViolations(container);
  });
});
