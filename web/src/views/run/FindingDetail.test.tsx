import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { Finding } from "@/api/contract";
import { HYPOTHESES, LEDGER } from "@/mocks/fixtures";
import { expectNoAxeViolations } from "@/test/axe";

import { EvidenceIndex } from "./EvidenceList";
import { FindingDetail } from "./FindingDetail";

const CONFLICT = LEDGER.find((finding) => finding.state === "CONFLICT")!;
const MEASURED_ONLY = LEDGER.find((finding) => finding.state === "DET_ONLY")!;
const MODEL_ONLY = LEDGER.find((finding) => finding.state === "LLM_ONLY_SUPPORTED")!;

describe("FindingDetail", () => {
  it("shows the full title, the seal in words and the measured and model sides", () => {
    render(<FindingDetail finding={CONFLICT} />);
    expect(screen.getByRole("heading", { level: 2, name: CONFLICT.title })).toBeInTheDocument();
    expect(screen.getByText("Conflict, needs review")).toBeInTheDocument();
    expect(screen.getByText("Needs review")).toBeInTheDocument();

    const measured = screen.getByRole("region", { name: "Measured" });
    expect(within(measured).getByText("Service version matches known CVEs")).toBeInTheDocument();

    const model = screen.getByRole("region", { name: "Model" });
    expect(within(model).getByText("Disputes")).toBeInTheDocument();
    expect(within(model).getByText("Agrees")).toBeInTheDocument();
    expect(within(model).getByText("Changed after seeing the measured result")).toBeInTheDocument();
    expect(within(model).getByText("Possible agreement bias")).toBeInTheDocument();
  });

  it("jumps from a fact chip to its evidence row and lights up every chip with that ID", async () => {
    const user = userEvent.setup();
    render(<FindingDetail finding={CONFLICT} />);
    const chips = screen.getAllByRole("button", { name: "f-nmap-3" });
    expect(chips.length).toBeGreaterThan(1);
    await user.click(chips[0]!);
    expect(document.getElementById(EvidenceIndex.anchor("f-nmap-3"))).toHaveFocus();
    for (const chip of screen.getAllByRole("button", { name: "f-nmap-3" })) {
      expect(chip).toHaveAttribute("data-highlighted", "true");
    }
  });

  it("shows who wrote the rule when the finding carries a credit, and nothing when it does not", () => {
    const credited: Finding = {
      ...CONFLICT,
      det_finding: { ...CONFLICT.det_finding!, attribution: "Sigma rule by Jane Doe (DRL 1.1)" },
    };
    const { unmount } = render(<FindingDetail finding={credited} />);
    expect(screen.getByText("Credit")).toBeInTheDocument();
    expect(screen.getByText("Sigma rule by Jane Doe (DRL 1.1)")).toBeInTheDocument();
    unmount();
    render(<FindingDetail finding={{ ...CONFLICT, det_finding: { ...CONFLICT.det_finding!, attribution: "" } }} />);
    expect(screen.queryByText("Credit")).toBeNull();
  });

  it("says when no rule raised the finding", () => {
    render(<FindingDetail finding={MODEL_ONLY} />);
    expect(screen.getByText("No deterministic rule raised this.")).toBeInTheDocument();
  });

  it("says when no model looked at the finding", () => {
    render(<FindingDetail finding={{ ...MEASURED_ONLY, llm_views: [] }} />);
    expect(screen.getByText("No model analysis for this finding.")).toBeInTheDocument();
  });

  it("marks facts only the model cites", () => {
    const finding: Finding = {
      ...CONFLICT,
      llm_views: [{ ...CONFLICT.llm_views[0]!, cited_fact_ids: ["f-nmap-3", "f-made-up"] }],
    };
    render(<FindingDetail finding={finding} />);
    const row = document.getElementById(EvidenceIndex.anchor("f-made-up"))!;
    expect(within(row).getByText("Only the model cites this")).toBeInTheDocument();
  });

  it("shows missing confidence as not available, never as zero", () => {
    render(<FindingDetail finding={CONFLICT} />);
    const calibrated = screen.getByText("Calibrated");
    expect(calibrated.nextElementSibling).toHaveTextContent("not available");
    expect(screen.queryByText("0.00")).toBeNull();
  });

  it("draws each known confidence on its own ruler, the rule's apart from the model's", () => {
    const { container } = render(<FindingDetail finding={CONFLICT} />);
    const needles = [...container.querySelectorAll<HTMLElement>("[data-needle]")];
    expect(needles.map((needle) => [needle.dataset.needle, needle.style.left])).toEqual([
      ["measured", "60%"],
      ["model", "55%"],
    ]);
    expect(screen.getByText("Provider agreement").nextElementSibling).toHaveTextContent("1/2");
  });

  it("keeps the needle on the ruler when a number is out of range, and still shows the number", () => {
    const { container } = render(<FindingDetail finding={{ ...CONFLICT, confidence: { ...CONFLICT.confidence, rule: 7 } }} />);
    expect(container.querySelector<HTMLElement>("[data-needle=measured]")!.style.left).toBe("100%");
    expect(screen.getByText("7.00")).toBeInTheDocument();
  });

  it("lists the weakness and CVEs only when the finding has them", () => {
    const { unmount } = render(<FindingDetail finding={CONFLICT} />);
    expect(screen.getByText("CVEs").nextElementSibling).toHaveTextContent("CVE-2023-38408");
    expect(screen.queryByText("Weakness")).toBeNull();
    unmount();
    render(<FindingDetail finding={{ ...CONFLICT, cwe: "CWE-1104", cves: [] }} />);
    expect(screen.getByText("Weakness").nextElementSibling).toHaveTextContent("CWE-1104");
    expect(screen.queryByText("CVEs")).toBeNull();
  });

  it("shows what only the rule names as a weakness on the measured side", () => {
    const det = { ...CONFLICT.det_finding!, cwe: "CWE-787" };
    render(<FindingDetail finding={{ ...CONFLICT, det_finding: det }} />);
    const row = within(screen.getByRole("region", { name: "Measured" })).getByText("Weakness and CVEs").nextElementSibling;
    expect(row).toHaveTextContent(/^CWE-787$/);
  });

  it("copes with an unknown stance and state from a newer server", () => {
    const finding = {
      ...HYPOTHESES[0]!,
      state: "SOMETHING_NEW",
      llm_views: [{ ...CONFLICT.llm_views[0]!, stance: "WONDERS" }],
    } as unknown as Finding;
    render(<FindingDetail finding={finding} />);
    expect(screen.getByText(/^Unknown state \(SOMETHING_NEW\)/)).toBeInTheDocument();
    expect(screen.getByText("Unknown stance (WONDERS)")).toBeInTheDocument();
  });

  it("offers a way back on narrow screens", async () => {
    const onBack = vi.fn();
    const user = userEvent.setup();
    render(<FindingDetail finding={CONFLICT} onBack={onBack} />);
    await user.click(screen.getByRole("button", { name: "Back to the list" }));
    expect(onBack).toHaveBeenCalledOnce();
  });

  it("has no axe violations", async () => {
    const { container } = render(<FindingDetail finding={CONFLICT} />);
    await expectNoAxeViolations(container);
  });
});
