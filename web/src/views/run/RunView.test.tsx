import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { RUN_DRY_INGEST, RUN_FAILED, RUN_LLM_OFF, RUN_RUNNING, RUN_WORKFLOW } from "@/mocks/fixtures";
import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

import { HYPOTHESES_NOTE } from "./HypothesesPanel";

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function tab(name: RegExp) {
  return screen.getByRole("tab", { name });
}

/** The value under a term in the run's title block. */
function fact(term: string) {
  return screen.getByText(term, { selector: "dt" }).nextElementSibling;
}

describe("RunView", () => {
  it("says it is loading before the run arrives, with no facts made up", async () => {
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    // Answers nothing itself, so the mock server's own handler replies once it is let go.
    server.use(http.get(`*/runs/${RUN_WORKFLOW}`, async () => void (await held)));
    renderRoute(`/runs/${RUN_WORKFLOW}`);
    expect(await screen.findByText("Loading the run.")).toBeInTheDocument();
    expect(screen.queryByRole("tablist")).toBeNull();
    expect(screen.queryByText("State", { selector: "dt" })).toBeNull();
    release();
    expect(await screen.findByRole("tablist", { name: "Run results" })).toBeInTheDocument();
    expect(screen.queryByText("Loading the run.")).toBeNull();
  });

  it("shows a finished workflow: header, ledger, hypotheses and disagreements apart", async () => {
    renderRoute(`/runs/${RUN_WORKFLOW}`);
    expect(await screen.findByRole("heading", { level: 1, name: "external-attack-surface" })).toBeInTheDocument();
    await waitFor(() => expect(tab(/^Ledger/)).toHaveTextContent("Ledger 7"));
    expect(tab(/^Hypotheses/)).toHaveTextContent("Hypotheses 2");
    expect(tab(/^Disagreements/)).toHaveTextContent("Disagreements 2");
    expect(screen.getByText("Finished")).toBeInTheDocument();
    expect(fact("State")).toHaveTextContent(/^Finished$/);
    expect(fact("Took")).toHaveTextContent("7 min 36 s");
    expect(fact("Exit code")).toHaveTextContent(/^1$/);
    expect(fact("Run")).toHaveTextContent(RUN_WORKFLOW);
    // Only a running run has a step and a count that is still going up.
    expect(screen.queryByText("Step", { selector: "dt" })).toBeNull();
    expect(screen.queryByText("Findings", { selector: "dt" })).toBeNull();

    const grid = screen.getByRole("grid", { name: "Findings" });
    expect(within(grid).getByText("OpenSSH 8.2p1 matches CVE-2023-38408 candidates")).toBeInTheDocument();
    // Hypotheses never sit in the ledger.
    expect(within(grid).queryByText("Order IDs look sequential; possible IDOR")).toBeNull();
  });

  it("lists the parts that failed without hiding the rest", async () => {
    renderRoute(`/runs/${RUN_WORKFLOW}`);
    const failed = await screen.findByRole("region", { name: "Parts that failed" });
    expect(failed).toHaveTextContent("openai: Rate limited after 2 retries; blind pass for step tls skipped.");
  });

  it("opens a finding from the address and from a click", async () => {
    const { user, router } = renderRoute(`/runs/${RUN_WORKFLOW}?f=a91d3e55c0b7f821`);
    const detail = await screen.findByTestId("finding-detail");
    expect(within(detail).getByRole("heading", { level: 2 })).toHaveTextContent("OpenSSH 8.2p1");

    await user.click(within(screen.getByRole("grid", { name: "Findings" })).getByText("DMARC policy is p=none"));
    await waitFor(() => expect(router.state.location.search).toContain("f=1f9a0d7e6c3b5a20"));
    expect(within(screen.getByTestId("finding-detail")).getByRole("heading", { level: 2 })).toHaveTextContent("DMARC policy is p=none");
  });

  it("switches tabs through the address so the back button works", async () => {
    const { user, router } = renderRoute(`/runs/${RUN_WORKFLOW}`);
    await waitFor(() => expect(tab(/^Hypotheses/)).toHaveTextContent("Hypotheses 2"));
    await user.click(tab(/^Hypotheses/));
    await waitFor(() => expect(router.state.location.search).toContain("tab=hypotheses"));
    expect(screen.getAllByText(HYPOTHESES_NOTE).length).toBeGreaterThan(0);
    expect(screen.getByRole("grid", { name: "Hypotheses" })).toHaveTextContent("Order IDs look sequential; possible IDOR");

    await user.click(tab(/^Disagreements/));
    await waitFor(() => expect(router.state.location.search).toContain("tab=disagreements"));
    expect(screen.getByRole("list", { name: "Disagreements" })).toBeInTheDocument();
  });

  it("opens straight on a tab named in the address and ignores an unknown one", async () => {
    renderRoute(`/runs/${RUN_WORKFLOW}?tab=disagreements`);
    expect(await screen.findByRole("list", { name: "Disagreements" })).toBeInTheDocument();
  });

  it("falls back to the ledger for an unknown tab", async () => {
    renderRoute(`/runs/${RUN_WORKFLOW}?tab=<script>`);
    await waitFor(() => expect(tab(/^Ledger/)).toHaveAttribute("aria-selected", "true"));
  });

  it("follows a running run live from its events", async () => {
    renderRoute(`/runs/${RUN_RUNNING}`);
    expect(await screen.findByRole("heading", { level: 1, name: "tls" })).toBeInTheDocument();
    expect(screen.getByText("Running")).toBeInTheDocument();
    expect(fact("Findings")).toHaveTextContent("0 so far");
    await waitFor(() => expect(fact("Step")).toHaveTextContent("subs"));
    expect(screen.queryByText("Took", { selector: "dt" })).toBeNull();
    expect(screen.getByText("The run is still going. Findings appear here as the server reports them.")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("cell-claude-R")).toHaveTextContent("running"));
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
    // The model's batches count up live under the matrix, with the tool's own steps logged.
    const live = screen.getByRole("region", { name: "Live progress" });
    expect(within(live).getByRole("table", { name: "Progress by stage and provider" })).toBeInTheDocument();
    expect(within(live).getByRole("progressbar", { name: "batches" })).toHaveAttribute("aria-valuenow", "50");
    expect(within(live).getByRole("log", { name: "Activity" })).toHaveTextContent("resolving example.com");
  });

  it("says when model analysis was off", async () => {
    renderRoute(`/runs/${RUN_LLM_OFF}`);
    expect(await screen.findByText("Model analysis was off for this run.")).toBeInTheDocument();
    await waitFor(() => expect(tab(/^Ledger/)).toHaveTextContent("Ledger 3"));
  });

  it("says what a run with findings analysed", async () => {
    renderRoute(`/runs/${RUN_LLM_OFF}`);
    const panel = await screen.findByRole("region", { name: "What was analysed" });
    expect(within(panel).getByRole("heading", { level: 3 })).toHaveTextContent("nmap on 10.20.0.0/28");
    expect(within(panel).getByText("Parsed nmap XML for 16 hosts: 4 up, 9 open ports")).toBeInTheDocument();
    expect(within(panel).getByText("hosts").closest("dt")?.nextElementSibling).toHaveTextContent("16 scanned, 4 up");
    expect(within(panel).queryByText(/Dry run/)).toBeNull();
    await waitFor(() => expect(tab(/^Ledger/)).toHaveTextContent("Ledger 3"));
    expect(within(panel).queryByText(/No findings in/)).toBeNull();
  });

  it("reads an empty dry run as no findings in what was analysed", async () => {
    renderRoute(`/runs/${RUN_DRY_INGEST}`);
    const panel = await screen.findByRole("region", { name: "What was analysed" });
    await waitFor(() =>
      expect(within(panel).getByText("No findings in ingest on s3://flow-logs/: Read 50 S3 objects (12.3 MB): 48,210 VPC flow records")).toBeInTheDocument(),
    );
    expect(within(panel).getByText("Dry run: nothing was stored")).toBeInTheDocument();
    expect(within(panel).getByText("objects read").closest("dt")?.nextElementSibling).toHaveTextContent("50 of 312");
    const sample = within(panel).getByText(/ACCEPT OK/);
    expect(sample.tagName).toBe("PRE");
    // A hostile sample line stays text.
    expect(sample).toHaveTextContent('<img src=x onerror="alert(1)"> token=REDACTED');
    expect(document.querySelector("img")).toBeNull();
    // The ledger's empty note names what was analysed too.
    const ledger = screen.getByRole("tabpanel");
    expect(within(ledger).getByText("No findings.")).toBeInTheDocument();
    expect(within(ledger).getByText(/^No findings in ingest on s3:\/\/flow-logs\//)).toBeInTheDocument();
  });

  it("shows nothing about coverage while a run is going", async () => {
    renderRoute(`/runs/${RUN_RUNNING}`);
    expect(await screen.findByRole("heading", { level: 1, name: "tls" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "What was analysed" })).toBeNull();
  });

  it("shows why a run failed", async () => {
    renderRoute(`/runs/${RUN_FAILED}`);
    expect(await screen.findByText("The S3 source needs an MFA code. Send mfa_token with the run.")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(fact("State")).toHaveTextContent(/^Failed$/);
    // The progress summary agrees, even when the stream ended without saying so.
    expect(within(screen.getByRole("region", { name: "Progress" })).getByText(/^Failed, /)).toBeInTheDocument();
  });

  it("warns when live updates stop, and keeps the rest of the page", async () => {
    server.use(http.get(`*/runs/${RUN_RUNNING}/events`, () => HttpResponse.json({ code: "not_found", detail: "gone" }, { status: 404 })));
    renderRoute(`/runs/${RUN_RUNNING}`);
    expect(await screen.findByText("Live updates stopped.")).toBeInTheDocument();
    expect(fact("State")).toHaveTextContent(/^Running$/);
    expect(screen.getByRole("region", { name: "Live progress" })).toBeInTheDocument();
  });

  it("says when there is no such run and offers a way back", async () => {
    renderRoute("/runs/r-00000000");
    expect(await screen.findByRole("heading", { level: 1, name: "No such run" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to runs" })).toHaveAttribute("href", "#/");
  });

  it("has no axe violations with the coverage panel", async () => {
    const { container } = renderRoute(`/runs/${RUN_DRY_INGEST}`);
    await screen.findByRole("region", { name: "What was analysed" });
    await expectNoAxeViolations(container);
  });

  it("has no axe violations", async () => {
    const { container } = renderRoute(`/runs/${RUN_WORKFLOW}`);
    await waitFor(() => expect(tab(/^Ledger/)).toHaveTextContent("Ledger 7"));
    await expectNoAxeViolations(container);
  });
});
