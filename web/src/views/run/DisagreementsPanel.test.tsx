import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";

import { LEDGER, LEDGER_LLM_OFF } from "@/mocks/fixtures";
import { expectNoAxeViolations } from "@/test/axe";

import { CONFLICT_NOTE, DisagreementsPanel } from "./DisagreementsPanel";

function Harness({ findings = LEDGER }: { findings?: typeof LEDGER }) {
  const [selected, setSelected] = useState<string | null>(null);
  return <DisagreementsPanel findings={findings} selected={selected} onSelect={setSelected} />;
}

describe("DisagreementsPanel", () => {
  it("lists only the findings where measured and model differ, conflicts first", () => {
    render(<Harness />);
    const list = screen.getByRole("list", { name: "Disagreements" });
    const items = within(list).getAllByRole("listitem").filter((item) => item.parentElement === list);
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("OpenSSH 8.2p1 matches CVE-2023-38408 candidates");
    expect(items[1]).toHaveTextContent("Content-Security-Policy allows a JSONP endpoint");
  });

  it("says why each one is listed, in words", () => {
    render(<Harness />);
    const first = within(screen.getByRole("list", { name: "Disagreements" })).getAllByRole("list", { name: "Why this is listed" })[0]!;
    expect(within(first).getAllByRole("listitem").map((item) => item.getAttribute("data-reason"))).toEqual([
      "conflict",
      "provider_disputes",
      "changed_after_reveal",
      "agreement_bias",
    ]);
    expect(first).toHaveTextContent("A provider may only be agreeing with the measured result");
  });

  it("explains that a conflict needs review but does not fail the build", () => {
    render(<Harness />);
    expect(screen.getAllByText(CONFLICT_NOTE)).toHaveLength(1);
  });

  it("shows the measured result next to the dissenting provider", () => {
    render(<Harness />);
    const first = within(screen.getByRole("list", { name: "Disagreements" })).getAllByRole("listitem")[0]!;
    expect(first).toHaveTextContent("Service version matches known CVEs");
    expect(first).toHaveTextContent("Provider A");
    expect(first).toHaveTextContent("Disputes");
    expect(first).toHaveTextContent("Changed after seeing the measured result");
  });

  it("opens the whole finding and goes back", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByRole("button", { name: /OpenSSH 8.2p1/ }));
    expect(screen.getByTestId("finding-detail")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /OpenSSH 8.2p1/ })).toHaveAttribute("aria-current", "true");
    await user.click(screen.getByRole("button", { name: "Back to the list" }));
    expect(screen.queryByTestId("finding-detail")).toBeNull();
    expect(screen.getByRole("button", { name: /OpenSSH 8.2p1/ })).toHaveFocus();
  });

  it("says so when there is nothing to review", () => {
    render(<Harness findings={LEDGER_LLM_OFF} />);
    expect(screen.getByText("No disagreements.")).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Disagreements" })).toBeNull();
  });

  it("has no axe violations", async () => {
    const { container } = render(<Harness />);
    await expectNoAxeViolations(container);
  });
});
