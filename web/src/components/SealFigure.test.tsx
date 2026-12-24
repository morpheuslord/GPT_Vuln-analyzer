import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";

import { expectNoAxeViolations } from "@/test/axe";

import { SealFigure } from "./SealFigure";

function Harness({ onPick }: { onPick: (state: string) => void }) {
  const [value, setValue] = useState("");
  return (
    <SealFigure
      counts={{ CONFLICT: 1, DET_ONLY: 2 }}
      value={value}
      onChange={(state) => {
        setValue(state);
        onPick(state);
      }}
    />
  );
}

describe("SealFigure", () => {
  it("starts on the first state that has findings and explains it", () => {
    render(<Harness onPick={() => undefined} />);
    expect(screen.getByRole("heading", { name: "Conflict, needs review" })).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /^Conflict, needs review: two half discs/ })).toBeInTheDocument();
  });

  it("filters by a state with findings and clears it on a second press", async () => {
    const picks: string[] = [];
    render(<Harness onPick={(state) => picks.push(state)} />);
    const measured = screen.getByRole("button", { name: /^Measured only/ });
    await userEvent.click(measured);
    expect(measured).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(measured);
    expect(picks).toEqual(["DET_ONLY", ""]);
  });

  it("only shows a state no finding is in", async () => {
    const picks: string[] = [];
    render(<Harness onPick={(state) => picks.push(state)} />);
    await userEvent.click(screen.getByRole("button", { name: /^Hypothesis/ }));
    expect(screen.getByRole("heading", { name: "Hypothesis" })).toBeInTheDocument();
    expect(picks).toEqual([]);
  });

  it("draws every state differently and has no axe violations", async () => {
    const { container } = render(<Harness onPick={() => undefined} />);
    const drawings = new Set<string>();
    for (const button of within(screen.getByRole("list")).getAllByRole("button")) {
      await userEvent.click(button);
      drawings.add(container.querySelector("svg[role=img]")!.innerHTML.replace(/bench-[^"')]+/g, "bench"));
    }
    expect(drawings.size).toBe(6);
    await expectNoAxeViolations(container);
  });
});
