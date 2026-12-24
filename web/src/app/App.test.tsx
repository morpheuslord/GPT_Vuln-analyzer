import { screen, waitFor, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

const { server } = mockServer();
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

describe("App shell", () => {
  it("puts the skip link first and moves focus to main", async () => {
    const { user } = renderRoute("/");
    await user.tab();
    const skip = screen.getByRole("link", { name: "Skip to content" });
    expect(skip).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(document.getElementById("main")).toHaveFocus();
  });

  it("marks the current page in the navigation", () => {
    renderRoute("/scope");
    const nav = screen.getAllByRole("navigation", { name: "Pages" })[0]!;
    expect(within(nav).getByRole("link", { name: "Scope" })).toHaveAttribute("aria-current", "page");
    expect(within(nav).getByRole("link", { name: "Runs" })).not.toHaveAttribute("aria-current");
  });

  it("counts a single run as part of Runs", () => {
    renderRoute("/runs/r-7f3a91c2");
    const nav = screen.getAllByRole("navigation", { name: "Pages" })[0]!;
    expect(within(nav).getByRole("link", { name: "Runs" })).toHaveAttribute("aria-current", "true");
  });

  it("folds the sidebar to icons, keeps every page name readable and remembers it", async () => {
    const { user } = renderRoute("/");
    await user.click(screen.getByRole("button", { name: "Fold sidebar" }));
    expect(screen.getByRole("button", { name: "Unfold sidebar" })).toBeInTheDocument();
    expect(window.localStorage.getItem("gva.sidebar")).toBe("off");
    const nav = screen.getByRole("navigation", { name: "Pages" });
    expect(within(nav).getAllByRole("link").map((link) => link.textContent)).toEqual(["Runs", "Launch", "Diff", "Scope", "Intel", "Settings"]);
  });

  it("switches the theme from the sidebar", async () => {
    const { user } = renderRoute("/");
    const dark = screen.getByRole("button", { name: "Dark theme" });
    await user.click(dark);
    expect(dark).toHaveAttribute("aria-pressed", "true");
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
  });

  it("shows a way back from an unknown address", () => {
    renderRoute("/no/such/page");
    expect(screen.getByRole("heading", { name: "No page here" })).toBeInTheDocument();
    expect(within(screen.getByRole("main")).getByRole("link", { name: "Runs" })).toHaveAttribute("href", "#/");
  });

  it("opens the palette with Ctrl+K, jumps to a page and returns focus on Escape", async () => {
    const { user, router } = renderRoute("/");
    const trigger = screen.getByRole("button", { name: /Search or jump/ });
    trigger.focus();
    await user.keyboard("{Control>}k{/Control}");
    const input = await screen.findByPlaceholderText("Go to a page, a run or an action");
    await user.type(input, "Intel");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/intel"));

    await user.keyboard("{Control>}k{/Control}");
    await screen.findByPlaceholderText("Go to a page, a run or an action");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByPlaceholderText("Go to a page, a run or an action")).toBeNull());
  });

  it("lists recent runs in the palette", async () => {
    const { user } = renderRoute("/");
    await user.keyboard("{Control>}k{/Control}");
    expect(await screen.findByText("external-attack-surface", { selector: "[cmdk-item] bdi" })).toBeInTheDocument();
  });

  it("navigates with g then a page key", async () => {
    const { user, router } = renderRoute("/");
    await user.keyboard("gd");
    await waitFor(() => expect(router.state.location.pathname).toBe("/diff"));
  });

  it("opens the shortcut list with ?", async () => {
    const { user } = renderRoute("/");
    await user.keyboard("?");
    expect(await screen.findByRole("heading", { name: "Keyboard shortcuts" })).toBeVisible();
    expect(screen.getByText("Go to Runs")).toBeInTheDocument();
  });

  it("says in words whether the server is reachable", async () => {
    renderRoute("/");
    expect((await screen.findAllByText("Connected, needs attention")).length).toBeGreaterThan(0);
  });

  it.each(["light", "dark"])("has no axe violations in the %s theme", async (theme) => {
    window.localStorage.setItem("gva.theme", theme);
    const { container } = renderRoute("/");
    await screen.findAllByText("Connected, needs attention");
    expect(document.documentElement.getAttribute("data-theme")).toBe(theme);
    await expectNoAxeViolations(container);
  });
});
