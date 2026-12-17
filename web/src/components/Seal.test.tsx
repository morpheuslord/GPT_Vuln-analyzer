import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { Seal } from "./Seal";

const STATES = ["AGREE", "DET_ONLY", "DET_DISPUTED", "LLM_ONLY_SUPPORTED", "LLM_ONLY_UNVERIFIED", "CONFLICT"];

describe("Seal", () => {
  it("draws a different mark for every state", () => {
    const drawings = STATES.map((state) => {
      const { container, unmount } = render(<Seal state={state} />);
      // Ignore generated ids; compare the shapes and their fills/strokes only.
      const markup = container.innerHTML.replace(/hatch-[^"')]+/g, "hatch");
      unmount();
      return markup;
    });
    expect(new Set(drawings).size).toBe(STATES.length);
  });

  it.each([
    ["AGREE", "Both agree"],
    ["DET_ONLY", "Measured only"],
    ["CONFLICT", "Conflict, needs review"],
  ])("labels %s as %s", (state, label) => {
    render(<Seal state={state} />);
    expect(screen.getByRole("img", { name: label })).toBeInTheDocument();
  });

  it("shows words instead of an image label when asked", () => {
    render(<Seal state="DET_DISPUTED" withLabel />);
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.getByText("Measured, disputed")).toBeInTheDocument();
  });

  it("renders an unknown state as an outline with the server's value", () => {
    render(<Seal state="SOMETHING_NEW" withLabel />);
    expect(screen.getByText("Unknown state (SOMETHING_NEW)")).toBeInTheDocument();
  });

  it("keeps hatch pattern ids unique per seal", () => {
    const { container } = render(
      <>
        <Seal state="DET_DISPUTED" />
        <Seal state="DET_DISPUTED" />
      </>,
    );
    const ids = [...container.querySelectorAll("pattern")].map((p) => p.id);
    expect(new Set(ids).size).toBe(2);
  });
});
