import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import type { Finding } from "@/api/contract";
import { LEDGER, makeFinding } from "@/mocks/fixtures";
import { expectNoAxeViolations } from "@/test/axe";

import { LedgerTable } from "./LedgerTable";

// jsdom lays nothing out, so every element measures 0x0 and the virtual list would show
// only its overscan. Give elements the size of a real scroller for these tests.
const sizes = {
  offsetHeight: Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetHeight"),
  offsetWidth: Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetWidth"),
};
beforeAll(() => {
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 640 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 960 });
});
afterAll(() => {
  for (const [name, descriptor] of Object.entries(sizes)) {
    if (descriptor) Object.defineProperty(HTMLElement.prototype, name, descriptor);
  }
});

function many(count: number): Finding[] {
  return Array.from({ length: count }, (_, index) =>
    makeFinding({
      fingerprint: `fp${String(index).padStart(6, "0")}`,
      tool: "nmap",
      subject: `192.0.2.${index % 255}:${1000 + index}`,
      title: `Finding number ${index}`,
      state: index % 7 === 0 ? "CONFLICT" : "DET_ONLY",
      severity: (index % 5) as Finding["severity"],
    }),
  );
}

function rows() {
  return screen.queryAllByRole("row").filter((row) => row.hasAttribute("data-index"));
}

function press(key: string, times = 1) {
  for (let count = 0; count < times; count += 1) {
    fireEvent.keyDown(document.activeElement ?? document.body, { key });
  }
}

describe("LedgerTable", () => {
  it("is a labelled grid with a header row and one tab stop", () => {
    render(<LedgerTable findings={LEDGER} selected={null} onSelect={() => undefined} label="Findings" />);
    const grid = screen.getByRole("grid", { name: "Findings" });
    expect(grid).toHaveAttribute("aria-rowcount", String(LEDGER.length + 1));
    expect(within(grid).getAllByRole("columnheader").map((cell) => cell.textContent)).toEqual([
      "State",
      "Severity",
      "Tool",
      "Subject",
      "Title",
      "Review",
    ]);
    const focusable = rows().filter((row) => row.tabIndex === 0);
    expect(focusable).toHaveLength(1);
    expect(focusable[0]).toHaveAttribute("aria-rowindex", "2");
  });

  it("renders ten thousand rows as a few dozen DOM rows", () => {
    render(<LedgerTable findings={many(10_000)} selected={null} onSelect={() => undefined} label="Findings" />);
    expect(screen.getByRole("grid")).toHaveAttribute("aria-rowcount", "10001");
    expect(rows().length).toBeGreaterThan(5);
    expect(rows().length).toBeLessThan(80);
  });

  // Five hundred re-renders of a 10,000-row list take a few seconds in jsdom, more on a busy
  // CI runner, so this one test gets more than the default five seconds.
  it("moves focus with j and k and keeps the focused row rendered", { timeout: 20_000 }, () => {
    render(<LedgerTable findings={many(10_000)} selected={null} onSelect={() => undefined} label="Findings" />);
    rows()[0]!.focus();
    press("j", 500);
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "502");
    expect(document.activeElement).toHaveAttribute("tabindex", "0");
    expect(rows().length).toBeLessThan(80);
    press("k", 2);
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "500");
    press("ArrowDown");
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "501");
  });

  it("jumps with Home, End and the page keys, and stops at the edges", () => {
    render(<LedgerTable findings={many(300)} selected={null} onSelect={() => undefined} label="Findings" />);
    rows()[0]!.focus();
    press("k");
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "2");
    press("End");
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "301");
    press("j");
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "301");
    press("Home");
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "2");
    press("PageDown");
    const after = Number(document.activeElement?.getAttribute("aria-rowindex"));
    expect(after).toBeGreaterThan(3);
    press("PageUp");
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "2");
  });

  it("opens a finding with Enter, Space or a click", async () => {
    const onSelect = vi.fn();
    const user = userEvent.setup();
    render(<LedgerTable findings={LEDGER} selected={null} onSelect={onSelect} label="Findings" />);
    rows()[0]!.focus();
    press("j");
    press("Enter");
    expect(onSelect).toHaveBeenLastCalledWith(LEDGER[1]!.fingerprint);
    press(" ");
    expect(onSelect).toHaveBeenCalledTimes(2);
    await user.click(screen.getByText(LEDGER[3]!.title));
    expect(onSelect).toHaveBeenLastCalledWith(LEDGER[3]!.fingerprint);
  });

  it("leaves modified keys to the browser", () => {
    render(<LedgerTable findings={LEDGER} selected={null} onSelect={() => undefined} label="Findings" />);
    rows()[0]!.focus();
    fireEvent.keyDown(document.activeElement!, { key: "j", ctrlKey: true });
    expect(document.activeElement).toHaveAttribute("aria-rowindex", "2");
  });

  it("marks the open finding as selected and starts focus there", () => {
    render(<LedgerTable findings={LEDGER} selected={LEDGER[2]!.fingerprint} onSelect={() => undefined} label="Findings" />);
    const selected = rows().filter((row) => row.getAttribute("aria-selected") === "true");
    expect(selected).toHaveLength(1);
    expect(selected[0]).toHaveAttribute("aria-rowindex", "4");
    expect(selected[0]!.tabIndex).toBe(0);
  });

  it("shows an empty list without a broken tab stop", () => {
    render(<LedgerTable findings={[]} selected={null} onSelect={() => undefined} label="Findings" />);
    expect(screen.getByRole("grid")).toHaveAttribute("aria-rowcount", "1");
    expect(rows()).toHaveLength(0);
  });

  it("has no axe violations", async () => {
    const { container } = render(<LedgerTable findings={LEDGER} selected={null} onSelect={() => undefined} label="Findings" />);
    await expectNoAxeViolations(container);
  });
});
