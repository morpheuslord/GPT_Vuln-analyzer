import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { HEALTH, TOOLS } from "@/mocks/fixtures";
import { mockServer } from "@/mocks/node";
import { expectNoAxeViolations } from "@/test/axe";
import { renderRoute } from "@/test/render";

import { LAST_LAUNCH_KEY, saveLast } from "./lastLaunch";
import { LaunchForm } from "./LaunchForm";

const { api, server } = mockServer();
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.resetHandlers();
  api.received.length = 0;
});
afterAll(() => server.close());

async function ready() {
  const view = renderRoute("/launch");
  // The tool list and the providers come from the server; wait for both.
  await screen.findByRole("option", { name: "nmap" });
  await screen.findByRole("checkbox", { name: "Claude" });
  return view;
}

describe("LaunchView", () => {
  it("starts a tool run and opens its page", async () => {
    const { user, router } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "nmap");
    await user.type(screen.getByRole("textbox", { name: "Target" }), "192.0.2.10");
    await user.click(screen.getByRole("button", { name: "Start run" }));

    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/runs\/r-mock\d{4}$/));
    expect(api.received[0]).toEqual({
      tool: "nmap",
      target: "192.0.2.10",
      inputs: { profile: 1, ports: "1-1024", service_detection: true },
      llm_mode: "blind-reveal",
      allow_intrusive: false,
      providers: ["claude", "ollama"],
    });
  });

  it("shows tools that cannot run as disabled, with the reason", async () => {
    await ready();
    const pcap = screen.getByRole("option", { name: /pcap \(cannot run: missing extra/ });
    expect(pcap).toBeDisabled();
  });

  it("moves focus to the first problem and announces the count", async () => {
    const { user } = await ready();
    await user.click(screen.getByRole("button", { name: "Start run" }));
    const select = screen.getByRole("combobox", { name: "Tool" });
    await waitFor(() => expect(select).toHaveFocus());
    expect(select).toHaveAttribute("aria-invalid", "true");
    expect(select).toHaveAccessibleDescription(/Choose a tool\./);
    await screen.findByText("One field needs fixing.");
    expect(api.received).toHaveLength(0);
  });

  it("refuses a bad MFA code before sending anything", async () => {
    const { user } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "tls");
    await user.type(screen.getByRole("textbox", { name: "Target (host)" }), "www.example.com");
    await user.type(screen.getByLabelText(/MFA code/), "12ab");
    await user.click(screen.getByRole("button", { name: "Start run" }));
    const mfa = screen.getByLabelText(/MFA code/);
    await waitFor(() => expect(mfa).toHaveFocus());
    expect(mfa).toHaveAccessibleDescription(/An MFA code is 6 to 8 digits\./);
    expect(api.received).toHaveLength(0);
  });

  it("sends the MFA code once and never stores it", async () => {
    const { user, router } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "tls");
    await user.type(screen.getByRole("textbox", { name: "Target (host)" }), "www.example.com");
    await user.type(screen.getByLabelText(/MFA code/), "123456");
    await user.click(screen.getByRole("button", { name: "Start run" }));

    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/runs\//));
    expect(api.received[0]).toMatchObject({ tool: "tls", target: "www.example.com", mfa_token: "123456" });
    const remembered = window.sessionStorage.getItem(LAST_LAUNCH_KEY) ?? "";
    expect(remembered).toContain('"tool":"tls"');
    expect(remembered).not.toMatch(/www\.example\.com|123456/);
    expect(window.localStorage.getItem(LAST_LAUNCH_KEY)).toBeNull();
  });

  it("refills the last launch without its secrets until the page is reloaded, then only its choices", async () => {
    const launched = new LaunchForm(TOOLS, {}, ["claude"]).withTool("tls");
    const { inputs } = launched.values;
    saveLast(launched.with({ target: "www.example.com", mfa: "654321", inputs: { ...inputs, port: "8443", profile: "modern" } }));
    const first = await ready();
    expect(screen.getByRole("textbox", { name: "Target (host)" })).toHaveValue("www.example.com");
    expect(screen.getByRole("textbox", { name: /Port/ })).toHaveValue("8443");
    expect(screen.getByLabelText(/MFA code/)).toHaveValue("");
    first.unmount();

    // A reload keeps the stored text and nothing else; the changed spacing stands in for a new page.
    const stored = window.sessionStorage.getItem(LAST_LAUNCH_KEY)!;
    window.sessionStorage.setItem(LAST_LAUNCH_KEY, `${stored} `);
    await ready();
    expect(screen.getByRole("combobox", { name: "Tool" })).toHaveValue("tls");
    expect(screen.getByRole("combobox", { name: /Mozilla profile/ })).toHaveValue("modern");
    expect(screen.getByRole("textbox", { name: /Port/ })).toHaveValue("443");
    expect(screen.getByRole("textbox", { name: "Target (host)" })).toHaveValue("");
  });

  it("hides a secret target as it is typed, sends it once and stores none of it", async () => {
    const { user, router } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "jwt");
    const field = screen.getByLabelText("Target (token)");
    expect(field).toHaveAttribute("type", "password");
    expect(field).toHaveAccessibleDescription(/not kept/);
    await user.type(field, "header.payload.signature");
    await user.click(screen.getByRole("button", { name: "Start run" }));

    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/runs\//));
    expect(api.received[0]).toMatchObject({ tool: "jwt", target: "header.payload.signature" });
    expect(window.sessionStorage.getItem(LAST_LAUNCH_KEY)).toContain("jwt");
    const everything = JSON.stringify([{ ...window.sessionStorage }, { ...window.localStorage }]);
    expect(everything).not.toContain("header.payload");
  });

  it("hides the MFA code, and a workflow value once its name says it is a secret", async () => {
    const { user } = await ready();
    expect(screen.getByLabelText(/MFA code/)).toHaveAttribute("type", "password");
    await user.click(screen.getByRole("radio", { name: /A workflow/ }));
    await user.click(screen.getByRole("button", { name: "Add an input" }));
    const value = screen.getByLabelText("Value 1");
    await user.type(screen.getByLabelText("Name 1"), "domain");
    expect(value).toHaveAttribute("type", "text");
    await user.clear(screen.getByLabelText("Name 1"));
    await user.type(screen.getByLabelText("Name 1"), "db_password");
    expect(value).toHaveAttribute("type", "password");
  });

  it("ignores a corrupt saved launch", async () => {
    window.sessionStorage.setItem(LAST_LAUNCH_KEY, "{not json");
    await ready();
    expect(screen.getByRole("combobox", { name: "Tool" })).toHaveValue("");
  });

  it("asks for consent before an intrusive tool", async () => {
    const { user } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "api");
    await user.type(screen.getByRole("textbox", { name: /Target/ }), "https://api.example.com/openapi.json");
    await user.click(screen.getByRole("button", { name: "Start run" }));
    const consent = screen.getByRole("checkbox", { name: "Allow intrusive probes" });
    await waitFor(() => expect(consent).toHaveFocus());
    expect(api.received).toHaveLength(0);

    await user.click(consent);
    await user.click(screen.getByRole("button", { name: "Start run" }));
    await waitFor(() => expect(api.received[0]).toMatchObject({ tool: "api", allow_intrusive: true }));
  });

  it("shows the server's refusal and focuses it", async () => {
    const { user, router } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "nmap");
    await user.type(screen.getByRole("textbox", { name: "Target" }), "10.0.0.1");
    await user.click(screen.getByRole("button", { name: "Start run" }));

    const box = await screen.findByTestId("launch-server-error");
    expect(box).toHaveTextContent("10.0.0.1 is denied by the scope");
    await waitFor(() => expect(box).toHaveFocus());
    expect(router.state.location.pathname).toBe("/launch");
    // The form keeps what was typed so the user can fix it.
    expect(screen.getByRole("textbox", { name: "Target" })).toHaveValue("10.0.0.1");
  });

  it("starts a workflow from pasted YAML", async () => {
    const { user, router } = await ready();
    await user.click(screen.getByRole("radio", { name: "A workflow" }));
    // user-event reads "[" as the start of a key name, so a literal bracket is typed as "[[".
    await user.type(screen.getByRole("textbox", { name: "Workflow YAML" }), "name: eas{Enter}steps: [[]");
    await user.click(screen.getByRole("button", { name: "Start run" }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/runs\/r-mock\d{4}$/));
    expect(api.received[0]).toMatchObject({ workflow: "name: eas\nsteps: []", inputs: {} });
  });

  it("turns model analysis off when no provider is usable", async () => {
    server.use(http.get("*/health", () => HttpResponse.json({ ...HEALTH, providers_usable: [] })));
    const { user } = renderRoute("/launch");
    await screen.findByText("No provider is usable on this server, so the run uses measured results only.");
    expect(screen.getByRole("checkbox", { name: "Claude" })).toBeDisabled();

    await screen.findByRole("option", { name: "tls" });
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "tls");
    await user.type(screen.getByRole("textbox", { name: "Target (host)" }), "www.example.com");
    await user.click(screen.getByRole("button", { name: "Start run" }));
    await waitFor(() => expect(api.received[0]).toMatchObject({ llm_mode: "off" }));
    expect(api.received[0]).not.toHaveProperty("providers");
  });

  it("says in the slip what will be sent, as it changes", async () => {
    const { user } = await ready();
    const slip = screen.getByRole("region", { name: "This run" });
    expect(slip).toHaveTextContent("None chosen");
    expect(slip).toHaveTextContent("Blind, then reveal, with Claude and Ollama (local)");
    expect(within(slip).getByRole("button", { name: "Start run" })).toHaveAttribute("type", "submit");

    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "nmap");
    await user.type(screen.getByRole("textbox", { name: "Target" }), "192.0.2.10");
    expect(slip).toHaveTextContent("Safe active");
    expect(slip).toHaveTextContent("192.0.2.10");
    expect(slip).toHaveTextContent("Tool defaults");
    await user.click(screen.getByRole("checkbox", { name: "Service detection" }));
    expect(slip).toHaveTextContent("Service detection off");
    await user.click(screen.getByRole("checkbox", { name: "Claude" }));
    expect(slip).toHaveTextContent("Blind, then reveal, with Ollama (local)");

    await user.type(screen.getByLabelText(/MFA code/), "123456");
    expect(slip).toHaveTextContent("Entered, not shown");
    expect(slip).not.toHaveTextContent("123456");
  });

  it("splits the form into named parts and names its groups of choices", async () => {
    const { user } = await ready();
    for (const name of ["What to run", "Scope", "Model analysis"]) {
      expect(screen.getByRole("heading", { level: 2, name })).toBeInTheDocument();
      expect(screen.getByRole("group", { name })).toBeInTheDocument();
    }
    await user.click(screen.getByRole("radio", { name: "A workflow" }));
    expect(screen.queryByRole("region", { name: "Scope" })).toBeNull();
    expect(screen.getByRole("group", { name: "Workflow source" })).toBeInTheDocument();
  });

  it("numbers the lines of pasted YAML and marks it as wrong when it is missing", async () => {
    const { user } = await ready();
    await user.click(screen.getByRole("radio", { name: "A workflow" }));
    await user.click(screen.getByRole("button", { name: "Start run" }));
    const yaml = screen.getByRole("textbox", { name: "Workflow YAML" });
    await waitFor(() => expect(yaml).toHaveFocus());
    expect(yaml).toBeInvalid();
    expect(yaml).toHaveAccessibleDescription(/Paste the workflow YAML\./);
    await user.type(yaml, "name: eas{Enter}steps:");
    expect(yaml.previousElementSibling?.children).toHaveLength(2);
    expect(screen.getByRole("region", { name: "This run" })).toHaveTextContent("Pasted YAML, 2 lines");
  });

  it("moves focus to the providers when none is chosen, and says why", async () => {
    const { user } = await ready();
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "nmap");
    await user.type(screen.getByRole("textbox", { name: "Target" }), "192.0.2.10");
    await user.click(screen.getByRole("checkbox", { name: "Claude" }));
    await user.click(screen.getByRole("checkbox", { name: "Ollama (local)" }));
    await user.click(screen.getByRole("button", { name: "Start run" }));
    const group = screen.getByRole("group", { name: "Providers" });
    await waitFor(() => expect(group).toHaveFocus());
    expect(group).toHaveAccessibleDescription(/Choose at least one provider/);
    expect(api.received).toHaveLength(0);
  });

  it("has no axe violations", async () => {
    const { container, user } = await ready();
    await expectNoAxeViolations(container);
    await user.selectOptions(screen.getByRole("combobox", { name: "Tool" }), "api");
    await user.click(screen.getByRole("button", { name: "Start run" }));
    await expectNoAxeViolations(container);
    await user.click(screen.getByRole("radio", { name: "A workflow" }));
    await user.click(screen.getByRole("button", { name: "Add an input" }));
    await expectNoAxeViolations(container);
  });
});
