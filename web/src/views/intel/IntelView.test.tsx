import { screen } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { CONTRACT_GAPS } from "@/api/gaps";
import { HEALTH } from "@/mocks/fixtures";
import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function health(body: object) {
  server.use(http.get("*/health", () => HttpResponse.json(body)));
}

describe("IntelView", () => {
  it("shows the snapshot's age and warns when it is stale", async () => {
    renderRoute("/intel");
    expect(await screen.findByRole("heading", { name: "Snapshot is 9 days old" })).toBeInTheDocument();
    expect(screen.getByText(/over a week/)).toBeInTheDocument();
    expect(screen.getByText("Intel snapshots are 9 days old (limit 7). Run gva intel update.")).toBeInTheDocument();
    expect(screen.getByText(CONTRACT_GAPS.intelSources)).toBeInTheDocument();
  });

  it("calls a fresh snapshot recent enough", async () => {
    health({ ...HEALTH, intel_age_days: 0.4, problems: [] });
    renderRoute("/intel");
    expect(await screen.findByRole("heading", { name: "Snapshot is less than a day old" })).toBeInTheDocument();
    expect(screen.getByText("Recent enough for triage.")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Problems the server reports" })).toBeNull();
  });

  it("says when there is no snapshot", async () => {
    health({ ...HEALTH, intel_age_days: null });
    renderRoute("/intel");
    expect(await screen.findByRole("heading", { name: "No intel snapshot yet" })).toBeInTheDocument();
  });

  it("asks for the token when the server only shares the basics", async () => {
    health({ status: "ok", version: "3.0.0", auth_required: true });
    renderRoute("/intel");
    expect(await screen.findByText("The server shares intel details only with a token.")).toBeInTheDocument();
  });

  it("ignores an absurd age instead of printing it", async () => {
    health({ ...HEALTH, intel_age_days: "soon" });
    renderRoute("/intel");
    expect(await screen.findByRole("heading", { name: "No intel snapshot yet" })).toBeInTheDocument();
  });

  it("copies the update command", async () => {
    const { user } = renderRoute("/intel");
    await user.click(await screen.findByRole("button", { name: "Copy command" }));
    expect(await screen.findByText("Copied.")).toBeInTheDocument();
    await expect(navigator.clipboard.readText()).resolves.toBe("gva intel update");
  });

  it("has no axe violations", async () => {
    const { container } = renderRoute("/intel");
    await screen.findByRole("heading", { name: "Snapshot is 9 days old" });
    await expectNoAxeViolations(container);
  });
});
