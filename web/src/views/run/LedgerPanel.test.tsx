import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState, type ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AnnouncerProvider } from "@/app/announcer";
import { PreferencesProvider } from "@/app/preferences";
import { ShortcutProvider } from "@/app/useShortcuts";
import { HYPOTHESES, LEDGER } from "@/mocks/fixtures";
import { expectNoAxeViolations } from "@/test/axe";

import { HypothesesPanel } from "./HypothesesPanel";
import { LedgerPanel } from "./LedgerPanel";

function show(panel: ReactElement) {
  return render(
    <PreferencesProvider>
      <ShortcutProvider>
        <AnnouncerProvider>{panel}</AnnouncerProvider>
      </ShortcutProvider>
    </PreferencesProvider>,
  );
}

function Ledger() {
  const [selected, setSelected] = useState<string | null>(null);
  return <LedgerPanel findings={LEDGER} selected={selected} onSelect={setSelected} label="Findings" idPrefix="ledger" empty={null} />;
}

function Hypotheses() {
  const [selected, setSelected] = useState<string | null>(null);
  return <HypothesesPanel hypotheses={HYPOTHESES} selected={selected} onSelect={setSelected} />;
}

function rowCount() {
  return Number(screen.getByRole("grid").getAttribute("aria-rowcount")) - 1;
}

afterEach(() => vi.useRealTimers());

describe("LedgerPanel", () => {
  it("filters by severity from the bar and keeps the select in step", async () => {
    const user = userEvent.setup();
    show(<Ledger />);
    const bar = within(screen.getByRole("group", { name: "Findings by severity" }));
    const high = bar.getByRole("button", { name: /^High/ });
    await user.click(high);
    expect(high).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("combobox", { name: "Severity" })).toHaveValue("high");
    expect(rowCount()).toBe(3);
    expect(screen.getByText("3 of 7 shown")).toBeInTheDocument();
    // The bar measures the whole run, whatever the filters leave.
    expect(bar.getByText("7 findings")).toBeInTheDocument();

    await user.selectOptions(screen.getByRole("combobox", { name: "Severity" }), "low");
    expect(bar.getByRole("button", { name: /^Low/ })).toHaveAttribute("aria-pressed", "true");
    await user.click(bar.getByRole("button", { name: /^Low/ }));
    expect(screen.getByRole("combobox", { name: "Severity" })).toHaveValue("");
    expect(rowCount()).toBe(7);
  });

  it("filters by state from the seal legend and keeps the select in step", async () => {
    const user = userEvent.setup();
    show(<Ledger />);
    const legend = within(screen.getByRole("region", { name: "What the seals mean" }));
    await user.click(legend.getByRole("button", { name: /^Measured only/ }));
    expect(screen.getByRole("combobox", { name: "State" })).toHaveValue("DET_ONLY");
    expect(rowCount()).toBe(2);
    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "AGREE");
    expect(legend.getByRole("button", { name: /^Both agree/ })).toHaveAttribute("aria-pressed", "true");
  });

  it("puts the open finding where the seals were, and focus back on its row on the way back", async () => {
    const user = userEvent.setup();
    show(<Ledger />);
    await user.click(screen.getByText("DMARC policy is p=none"));
    expect(screen.getByTestId("finding-detail")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "What the seals mean" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Back to the list" }));
    expect(screen.queryByTestId("finding-detail")).toBeNull();
    expect(document.activeElement).toHaveAttribute("role", "row");
    expect(document.activeElement).toHaveTextContent("DMARC policy is p=none");
  });

  it("jumps to the text box with / and announces what the filter left", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    show(<Ledger />);
    await user.keyboard("/");
    expect(screen.getByRole("searchbox", { name: /^Filter by text/ })).toHaveFocus();
    await user.keyboard("spf");
    act(() => vi.advanceTimersByTime(500));
    expect(screen.getByTestId("announcer-polite")).toHaveTextContent("1 of 7 shown.");
  });

  it("says so when the filters leave nothing", async () => {
    const user = userEvent.setup();
    show(<Ledger />);
    await user.type(screen.getByRole("searchbox"), "no such text");
    expect(screen.getByText("Nothing matches these filters.")).toBeInTheDocument();
    expect(screen.queryByRole("grid")).toBeNull();
  });

  it("counts hypotheses as hypotheses and leaves out the seals, which are all the same", () => {
    show(<Hypotheses />);
    expect(within(screen.getByRole("group", { name: "Hypotheses by severity" })).getByText("2 hypotheses")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "What the seals mean" })).toBeNull();
    expect(screen.queryByRole("combobox", { name: "State" })).toBeNull();
  });

  it("has no axe violations", async () => {
    const { container } = show(<Ledger />);
    await expectNoAxeViolations(container);
  });
});
