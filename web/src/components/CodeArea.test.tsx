import { fireEvent, render, screen } from "@testing-library/react";
import { createRef, useState } from "react";
import { describe, expect, it, vi } from "vitest";

import { CodeArea } from "./CodeArea";

function gutter() {
  return screen.getByRole("textbox").previousElementSibling as HTMLElement;
}

describe("CodeArea", () => {
  it("numbers every line, the empty last one too, and hides the numbers from screen readers", () => {
    const { rerender } = render(<CodeArea aria-label="YAML" value="" readOnly />);
    expect(gutter()).toHaveAttribute("aria-hidden", "true");
    expect(gutter().children).toHaveLength(1);
    rerender(<CodeArea aria-label="YAML" value={"a: 1\nb: 2\n"} readOnly />);
    expect(gutter()).toHaveTextContent("123");
    expect(screen.getByRole("textbox")).toHaveAttribute("wrap", "off");
  });

  it("makes the number of a bad line stand out and no other", () => {
    render(<CodeArea aria-label="YAML" value={"a\nb\nc"} badLines={new Set([2])} readOnly />);
    const marked = [...gutter().children].filter((line) => line.classList.contains("text-st-fail"));
    expect(marked.map((line) => line.textContent)).toEqual(["2"]);
    expect(marked[0]).toHaveClass("font-medium");
  });

  it("scrolls the numbers with the text and still calls the caller's handler", () => {
    const onScroll = vi.fn();
    render(<CodeArea aria-label="YAML" value={"a\nb\nc"} onScroll={onScroll} readOnly />);
    const area = screen.getByRole("textbox");
    area.scrollTop = 48;
    fireEvent.scroll(area);
    expect(gutter().scrollTop).toBe(48);
    expect(onScroll).toHaveBeenCalledOnce();
  });

  it("is a real textarea: ref, change events, name, description and error state pass through", () => {
    const ref = createRef<HTMLTextAreaElement>();
    function Host() {
      const [value, setValue] = useState("one\ntwo");
      return (
        <>
          <label htmlFor="yaml">Workflow YAML</label>
          <CodeArea ref={ref} id="yaml" value={value} aria-describedby="why" aria-invalid onChange={(event) => setValue(event.target.value)} />
          <p id="why">Paste the workflow.</p>
        </>
      );
    }
    render(<Host />);
    const area = screen.getByRole("textbox", { name: "Workflow YAML" });
    expect(area).toBe(ref.current);
    expect(area).toBeInvalid();
    expect(area).toHaveAccessibleDescription("Paste the workflow.");

    fireEvent.change(area, { target: { value: "one\ntwo\nthree" } });
    expect(gutter().children).toHaveLength(3);
    ref.current?.focus();
    ref.current?.setSelectionRange(4, 4);
    expect(area).toHaveFocus();
    expect(ref.current?.selectionStart).toBe(4);
  });

  it("keeps hostile text as text", () => {
    const { container } = render(<CodeArea aria-label="YAML" value={"</textarea><img src=x onerror=alert(1)>"} readOnly />);
    expect(container.querySelector("img")).toBeNull();
  });
});
