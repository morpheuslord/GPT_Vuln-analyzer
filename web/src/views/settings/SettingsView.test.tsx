import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { CONTRACT_GAPS } from "@/api/gaps";
import { HEALTH } from "@/mocks/fixtures";
import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

const TOKEN = "s3cret-token";
const { server } = mockServer({ requireToken: TOKEN });
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function tokenBox() {
  return screen.getByLabelText(/^(Token|Replace token)/);
}

describe("SettingsView", () => {
  it("keeps the token in this tab only and never shows it back", async () => {
    const { user } = renderRoute("/settings");
    expect(screen.getByText(/No token is set\./)).toBeInTheDocument();
    expect(tokenBox()).toHaveAttribute("type", "password");
    expect(tokenBox()).toHaveAttribute("autocomplete", "off");

    await user.type(tokenBox(), TOKEN);
    await user.click(screen.getByRole("button", { name: "Save token" }));

    expect(window.sessionStorage.getItem("gva.token")).toBe(TOKEN);
    expect(JSON.stringify({ ...window.localStorage })).not.toContain(TOKEN);
    expect(tokenBox()).toHaveValue("");
    expect(screen.getByText(/A token is set for this tab\./)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(TOKEN);
  });

  it("shows what the server can do once the token is set", async () => {
    // A version the fixtures never use, so only a view that reads the server's answer can show it.
    const served = "9.8.7rc6";
    server.use(http.get("*/health", () => HttpResponse.json({ ...HEALTH, version: served })));
    window.sessionStorage.setItem("gva.token", TOKEN);
    renderRoute("/settings");
    const table = await screen.findByRole("table", { name: "Model providers" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((row) => row.textContent)).toEqual([
      "OpenAINot usable on this server",
      "ClaudeUsable",
      "GeminiNot usable on this server",
      "Ollama (local)Usable",
    ]);
    expect(screen.getByText(served)).toBeInTheDocument();
    expect(screen.queryByText(HEALTH.version)).toBeNull();
    expect(screen.getByText("Working with problems")).toBeInTheDocument();
    expect(screen.getByText(CONTRACT_GAPS.providerDetails)).toBeInTheDocument();
  });

  it("only says that provider details need the token before one is set", async () => {
    server.use(http.get("*/health", () => HttpResponse.json({ status: "ok", version: "2.0.0", auth_required: true })));
    renderRoute("/settings");
    expect(await screen.findByText("Provider details need the token.")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Model providers" })).toBeNull();
  });

  it("refuses a token that cannot go in a header", async () => {
    const { user } = renderRoute("/settings");
    await user.type(tokenBox(), "two words");
    await user.click(screen.getByRole("button", { name: "Save token" }));
    expect(tokenBox()).toHaveAccessibleDescription(/A token is one line of visible characters with no spaces\./);
    expect(window.sessionStorage.getItem("gva.token")).toBeNull();
  });

  it("forgets the token", async () => {
    window.sessionStorage.setItem("gva.token", TOKEN);
    const { user } = renderRoute("/settings");
    await user.click(screen.getByRole("button", { name: "Forget token" }));
    expect(window.sessionStorage.getItem("gva.token")).toBeNull();
    expect(screen.getByText(/No token is set\./)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Forget token" })).toBeNull();
  });

  it("does not render health fields the contract does not know", async () => {
    server.use(
      http.get("*/health", () => HttpResponse.json({ ...HEALTH, secret_key: "do-not-show", motd: "<b>hi</b>" })),
    );
    window.sessionStorage.setItem("gva.token", TOKEN);
    renderRoute("/settings");
    await screen.findByRole("table", { name: "Model providers" });
    expect(document.body.textContent).not.toContain("do-not-show");
    expect(document.body.textContent).not.toContain("<b>hi</b>");
  });

  it("changes the theme and single-key shortcuts", async () => {
    const { user } = renderRoute("/settings");
    await user.selectOptions(screen.getByRole("combobox", { name: "Theme" }), "dark");
    await waitFor(() => expect(document.documentElement.dataset.theme ?? document.documentElement.className).toContain("dark"));

    const single = screen.getByRole("checkbox", { name: "Single-key shortcuts" });
    expect(single).toBeChecked();
    await user.click(single);
    expect(single).not.toBeChecked();
    expect(window.localStorage.getItem("gva.shortcuts.single")).toBe("off");
  });

  it("remembers the live progress choices in this browser", async () => {
    const { user } = renderRoute("/settings");
    const log = screen.getByRole("checkbox", { name: "Show the activity log" });
    const verbose = screen.getByRole("checkbox", { name: "Show every detail" });
    expect(log).toBeChecked();
    expect(verbose).not.toBeChecked();
    await user.click(log);
    await user.click(verbose);
    expect(window.localStorage.getItem("gva.progress.activity")).toBe("off");
    expect(window.localStorage.getItem("gva.progress.verbose")).toBe("on");
  });

  it("remembers row height, motion and the sidebar in this browser and applies them at once", async () => {
    const { user } = renderRoute("/settings");
    await user.selectOptions(screen.getByRole("combobox", { name: "Row height" }), "Compact");
    await user.selectOptions(screen.getByRole("combobox", { name: "Motion" }), "Off");
    await user.selectOptions(screen.getByRole("combobox", { name: "Sidebar" }), "Icons only");
    expect(window.localStorage.getItem("gva.density")).toBe("compact");
    expect(window.localStorage.getItem("gva.motion")).toBe("off");
    expect(window.localStorage.getItem("gva.sidebar")).toBe("off");
    expect(document.documentElement).toHaveAttribute("data-motion", "off");
    expect(screen.getByRole("button", { name: "Unfold sidebar" })).toBeInTheDocument();

    await user.selectOptions(screen.getByRole("combobox", { name: "Motion" }), "Match system");
    expect(document.documentElement).not.toHaveAttribute("data-motion");
  });

  it("has no axe violations", async () => {
    window.sessionStorage.setItem("gva.token", TOKEN);
    const { container } = renderRoute("/settings");
    await screen.findByRole("table", { name: "Model providers" });
    await expectNoAxeViolations(container);
  });
});
