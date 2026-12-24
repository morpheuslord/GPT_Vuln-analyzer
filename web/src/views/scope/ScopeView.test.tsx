import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

import { EXAMPLE_SCOPE } from "./scopeSchema";

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function editor() {
  return screen.getByRole("textbox", { name: "Scope file (YAML)" });
}

/** Typing YAML key by key is slow and fights user-event's brace syntax; set the value directly. */
function setText(text: string) {
  fireEvent.change(editor(), { target: { value: text } });
}

describe("ScopeView", () => {
  it("starts empty and loads the example", async () => {
    const { user } = renderRoute("/scope");
    expect(editor()).toHaveValue("");
    expect(screen.getByText("No scope yet.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load example" }));
    expect(editor()).toHaveValue(EXAMPLE_SCOPE);
    expect(await screen.findByText("Looks valid")).toBeInTheDocument();
    expect(screen.getByText("Allows 1 address range, 2 domains, 1 URL prefix.")).toBeInTheDocument();
    expect(screen.getByText("Denies 2 entries; deny rules win.")).toBeInTheDocument();
    expect(screen.getByText("Intrusive probes are not allowed.")).toBeInTheDocument();
  });

  it("lists problems with their lines and moves the caret there", async () => {
    const { user } = renderRoute("/scope");
    setText("allow:\n  domains: [example.com]\n  cidr: [192.0.2.0/24]\n");
    expect(await screen.findByText("1 problem to fix")).toBeInTheDocument();
    expect(editor()).toHaveAttribute("aria-invalid", "true");
    expect(editor()).toHaveAccessibleDescription(/Unknown key "cidr"/);

    const numbers = [...editor().previousElementSibling!.children];
    expect(numbers.filter((line) => line.classList.contains("text-st-fail")).map((line) => line.textContent)).toEqual(["3"]);

    await user.click(screen.getByRole("button", { name: "Line 3" }));
    expect(editor()).toHaveFocus();
    const area = editor() as HTMLTextAreaElement;
    expect(area.selectionStart).toBe("allow:\n  domains: [example.com]\n".length);
  });

  it("says where the draft is kept", () => {
    renderRoute("/scope");
    expect(editor()).toHaveAccessibleDescription(/Your scope draft is kept in this browser/);
  });

  it("saves the draft to this browser and keeps it across visits", async () => {
    const { user, unmount } = renderRoute("/scope");
    setText("allow:\n  domains: [example.com]\n");
    await user.click(screen.getByRole("button", { name: "Save draft" }));
    expect(screen.getByText("Draft saved in this browser.")).toBeInTheDocument();
    expect(window.localStorage.getItem("gva.scope.draft")).toBe("allow:\n  domains: [example.com]\n");
    unmount();

    renderRoute("/scope");
    expect(editor()).toHaveValue("allow:\n  domains: [example.com]\n");
  });

  it("never runs markup pasted into the scope", async () => {
    const { container } = renderRoute("/scope");
    setText('"<img src=x onerror=alert(1)>": 1\n');
    await screen.findByText(/problem to fix/);
    expect(container.querySelector("main img")).toBeNull();
    expect(within(screen.getByRole("complementary", { name: "Scope check" })).getByText(/Unknown key "<img/)).toBeInTheDocument();
  });

  it("numbers lines without exposing the numbers to screen readers", () => {
    renderRoute("/scope");
    setText("a: 1\nb: 2\nc: 3");
    const gutter = editor().previousElementSibling!;
    expect(gutter).toHaveAttribute("aria-hidden", "true");
    expect(gutter.children).toHaveLength(3);
  });

  it("has no axe violations, with and without errors", async () => {
    const { container } = renderRoute("/scope");
    setText(EXAMPLE_SCOPE);
    await screen.findByText("Looks valid");
    await expectNoAxeViolations(container);
    setText("allow: [");
    await waitFor(() => expect(screen.getByText(/to fix/)).toBeInTheDocument());
    await expectNoAxeViolations(container);
  });
});
