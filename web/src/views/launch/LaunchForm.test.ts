import { describe, expect, it } from "vitest";

import type { ToolInfo } from "@/api/contract";
import { TOOLS } from "@/mocks/fixtures";

import { LaunchForm, ToolSchema } from "./LaunchForm";

const USABLE = ["claude", "ollama"];

function form(values: Partial<LaunchForm["values"]> = {}, usable: string[] = USABLE) {
  return new LaunchForm(TOOLS, values, usable);
}

function fieldsOf(errors: { field: string }[]): string[] {
  return errors.map((error) => error.field);
}

describe("ToolSchema", () => {
  it("reads plain types, bounds, defaults and the target", () => {
    const schema = new ToolSchema(TOOLS[0]!.input_schema);
    const fields = schema.fields();
    expect(fields.map((field) => [field.name, field.kind])).toEqual([
      ["target", "string"],
      ["profile", "integer"],
      ["ports", "string"],
      ["service_detection", "boolean"],
    ]);
    expect(fields[1]).toMatchObject({ minimum: 1, maximum: 10, defaultValue: 1, label: "Profile" });
    expect(schema.primary()?.name).toBe("target");
  });

  it("uses the first required text field when there is no target", () => {
    expect(new ToolSchema(TOOLS[1]!.input_schema).primary()?.name).toBe("host");
    expect(new ToolSchema(TOOLS.find((tool) => tool.name === "score")!.input_schema).primary()).toBeNull();
  });

  it("follows Optional and local $ref enums", () => {
    const schema = new ToolSchema({
      type: "object",
      $defs: { Mode: { enum: ["fast", "slow"], type: "string" } },
      properties: {
        mode: { $ref: "#/$defs/Mode" },
        limit: { anyOf: [{ type: "integer", exclusiveMinimum: 0 }, { type: "null" }], default: null },
        tags: { type: "array", items: { type: "string" } },
        extra: { type: "object" },
        some_flag: {},
      },
    });
    const fields = Object.fromEntries(schema.fields().map((field) => [field.name, field]));
    expect(fields.mode).toMatchObject({ kind: "enum", options: ["fast", "slow"] });
    expect(fields.limit).toMatchObject({ kind: "integer", minimum: 1 });
    expect(fields.tags?.kind).toBe("list");
    expect(fields.extra?.kind).toBe("json");
    expect(fields.some_flag).toMatchObject({ kind: "json", label: "Some flag" });
  });

  it("marks inputs that hold a secret, and not the ones that only name a file or variable", () => {
    const fields = new ToolSchema({
      type: "object",
      properties: {
        token: { type: "string", format: "password", writeOnly: true },
        code: { anyOf: [{ type: "string", format: "password", writeOnly: true }, { type: "null" }] },
        api_key: { type: "string" },
        passwords_file: { type: "string" },
        token_env: { type: "string" },
        mfa: { type: "boolean" },
      },
    }).fields();
    expect(fields.filter((field) => field.secret).map((field) => field.name)).toEqual(["token", "code", "api_key"]);
  });

  it("survives an absurd schema without throwing", () => {
    const schema = new ToolSchema({ properties: { a: null, b: { $ref: "https://evil.example/x" }, c: { enum: [] } } } as never);
    expect(() => schema.fields()).not.toThrow();
    expect(new ToolSchema(undefined).fields()).toEqual([]);
    expect(new ToolSchema({ properties: { x: { $ref: "#/$defs/missing" } } }).fields()[0]?.kind).toBe("json");
  });
});

describe("LaunchForm", () => {
  it("prefills a tool's defaults but leaves the target to the Target field", () => {
    const next = form().withTool("nmap");
    expect(next.values.inputs).toEqual({ profile: "1", ports: "1-1024", service_detection: true });
    expect(next.inputFields().map((field) => field.name)).not.toContain("target");
  });

  it("builds the exact scan request", () => {
    const next = form()
      .withTool("nmap")
      .with({ target: " 192.0.2.10 ", providers: ["claude"], llmMode: "blind-reveal" });
    next.values.inputs.profile = "3";
    expect(next.validate()).toEqual([]);
    expect(next.toScanRequest()).toEqual({
      tool: "nmap",
      target: "192.0.2.10",
      inputs: { profile: 3, ports: "1-1024", service_detection: true },
      llm_mode: "blind-reveal",
      allow_intrusive: false,
      providers: ["claude"],
    });
  });

  it("sends a scope only when the draft is chosen", () => {
    const scope = { allow: { cidrs: ["192.0.2.0/24"] } };
    const base = form().withTool("tls").with({ target: "www.example.com" });
    expect(base.toScanRequest(scope as never).scope).toBeUndefined();
    expect(base.with({ scopeChoice: "draft" }).toScanRequest(scope as never).scope).toEqual(scope);
  });

  it("refuses a scope draft with errors", () => {
    const next = form().withTool("tls").with({ target: "www.example.com", scopeChoice: "draft" });
    expect(fieldsOf(next.validate({ ok: false }))).toContain("scope");
    expect(fieldsOf(next.validate({ ok: true }))).not.toContain("scope");
  });

  it("reports every missing or wrong value in page order", () => {
    const next = form().withTool("nmap").with({ mfa: "12ab" });
    next.values.inputs.profile = "11";
    const errors = next.validate();
    expect(fieldsOf(errors)).toEqual(["target", "input.profile", "mfa"]);
    expect(errors[1]?.message).toBe("Use 10 or less.");
    expect(errors[2]?.message).toBe("An MFA code is 6 to 8 digits.");
  });

  it.each([
    ["1.5", "Enter a whole number."],
    ["0", "Use 1 or more."],
    ["1e3", "Enter a whole number."],
    ["   ", null],
  ])("checks integer %j", (raw, message) => {
    const next = form().withTool("nmap").with({ target: "192.0.2.1" });
    next.values.inputs.profile = raw;
    const error = next.validate().find((item) => item.field === "input.profile");
    expect(error?.message ?? null).toBe(message);
  });

  it("lists the findings run before the scope, as the page does", () => {
    const next = form().withTool("score").with({ scopeChoice: "draft" });
    expect(fieldsOf(next.validate({ ok: false }))).toEqual(["findings", "scope"]);
  });

  it("knows which inputs were changed from the tool's defaults", () => {
    const next = form().withTool("nmap");
    const names = () => next.changedInputs().map((field) => field.name);
    expect(names()).toEqual([]);
    Object.assign(next.values.inputs, { ports: "80,443", service_detection: false });
    expect(names()).toEqual(["ports", "service_detection"]);
    // An emptied field is not sent, so the server's default applies.
    next.values.inputs.ports = " ";
    expect(names()).toEqual(["service_detection"]);
  });

  it("asks for a tool, refuses one that cannot run and needs a findings run for score", () => {
    expect(fieldsOf(form().validate())).toEqual(["tool"]);
    expect(form().withTool("pcap").validate()[0]?.message).toContain("missing extra");
    expect(fieldsOf(form().withTool("score").validate())).toEqual(["findings"]);
    const score = form().withTool("score").with({ findingsRunId: "r-7f3a91c2" });
    expect(score.toScanRequest()).toMatchObject({ findings_run_id: "r-7f3a91c2" });
    expect(score.toScanRequest().target).toBeUndefined();
  });

  it("needs consent for an intrusive tool and only sends it for one", () => {
    const api = form().withTool("api").with({ target: "https://api.example.com/openapi.json" });
    expect(api.requiresIntrusiveConsent()).toBe(true);
    expect(fieldsOf(api.validate())).toEqual(["intrusive"]);
    expect(api.with({ allowIntrusive: true }).toScanRequest().allow_intrusive).toBe(true);
    const tls = form().withTool("tls").with({ target: "www.example.com", allowIntrusive: true });
    expect(tls.toScanRequest().allow_intrusive).toBe(false);
  });

  it("switching tools drops consent and the findings run", () => {
    const next = form().withTool("api").with({ allowIntrusive: true, findingsRunId: "r-1" }).withTool("tls");
    expect(next.values.allowIntrusive).toBe(false);
    expect(next.values.findingsRunId).toBe("");
  });

  it("forces model analysis off when no provider is usable", () => {
    const off = form({ llmMode: "blind-reveal", providers: ["openai"] }, []);
    expect(off.values.llmMode).toBe("off");
    const request = off.withTool("tls").with({ target: "www.example.com" }).toScanRequest();
    expect(request.llm_mode).toBe("off");
    expect(request.providers).toBeUndefined();
  });

  it("never sends a provider the server cannot use", () => {
    const next = form().withTool("tls").with({ target: "www.example.com", providers: ["openai", "claude"] });
    expect(next.toScanRequest().providers).toEqual(["claude"]);
    expect(fieldsOf(next.with({ providers: ["openai"] }).validate())).toEqual(["providers"]);
  });

  it("builds workflow requests from text or a path", () => {
    const text = form({ mode: "workflow", workflowText: "name: eas\nsteps: []\n" }).with({
      workflowInputs: [
        { key: " domain ", value: "example.com" },
        { key: "", value: "" },
      ],
    });
    expect(text.validate()).toEqual([]);
    expect(text.toWorkflowRequest()).toMatchObject({ workflow: "name: eas\nsteps: []\n", inputs: { domain: "example.com" } });

    const path = form({ mode: "workflow", workflowSource: "path", workflowPath: "flows/eas.yml" });
    expect(path.toWorkflowRequest()).toMatchObject({ workflow_path: "flows/eas.yml" });
    expect(path.toWorkflowRequest().workflow).toBeUndefined();
    expect(fieldsOf(path.with({ workflowPath: "flows/eas.json" }).validate())).toEqual(["workflowPath"]);
  });

  it("refuses duplicate and nameless workflow inputs", () => {
    const base = form({ mode: "workflow", workflowText: "name: x" });
    expect(
      fieldsOf(base.with({ workflowInputs: [{ key: "", value: "orphan" }] }).validate()),
    ).toEqual(["workflowInputs"]);
    expect(
      fieldsOf(
        base.with({ workflowInputs: [{ key: "a", value: "1" }, { key: " a", value: "2" }] }).validate(),
      ),
    ).toEqual(["workflowInputs"]);
  });

  it("sends the MFA code once and never remembers it", () => {
    const next = form().withTool("tls").with({ target: "www.example.com", mfa: "123456" });
    expect(next.validate()).toEqual([]);
    expect(next.toScanRequest().mfa_token).toBe("123456");
    expect(next.remembered()).not.toHaveProperty("mfa");
    expect(JSON.stringify(next.remembered())).not.toContain("123456");
    expect(next.with({ mfa: "" }).toScanRequest()).not.toHaveProperty("mfa_token");
  });

  it("lets the browser store what was picked and nothing that was typed", () => {
    const picker: ToolInfo = {
      name: "picker",
      summary: "",
      tier: "passive",
      status: "ok",
      input_schema: {
        type: "object",
        properties: {
          target: { type: "string" },
          level: { type: "string", enum: ["low", "high"], default: "low" },
          deep: { type: "boolean", default: false },
          count: { type: "integer", default: 5 },
          note: { type: "string", default: "none" },
          hosts: { type: "array", items: { type: "string" } },
          extra: { type: "object" },
          key_kind: { type: "string", enum: ["a", "b"], writeOnly: true },
        },
      },
    };
    const base = new LaunchForm([picker], {}, ["claude"]).withTool("picker");
    const typed = "typed-in-by-hand";
    const filled = base.with({
      target: typed,
      mfa: "123456",
      inputs: { ...base.values.inputs, level: "high", deep: true, count: "77", note: typed, hosts: typed, extra: typed, key_kind: "b" },
      workflowText: typed,
      workflowPath: typed,
      workflowInputs: [{ key: typed, value: typed }],
    });
    expect(filled.choices()).toEqual({
      mode: "tool",
      tool: "picker",
      scopeChoice: "none",
      findingsRunId: "",
      workflowSource: "text",
      providers: ["claude"],
      llmMode: "blind-reveal",
      allowIntrusive: false,
      inputs: { level: "high", deep: true },
    });
    // What was not stored comes back as the tool's default.
    expect(new LaunchForm([picker], filled.choices(), ["claude"]).values.inputs).toMatchObject({ level: "high", deep: true, count: "5", note: "none" });
  });

  it("never remembers what a tool marks as secret, nor text that holds a credential", () => {
    const vault: ToolInfo = {
      name: "vault",
      summary: "",
      tier: "passive",
      status: "ok",
      input_schema: {
        type: "object",
        properties: {
          token: { type: "string", format: "password", writeOnly: true },
          client_secret: { type: "string" },
          mfa_token: { type: "string", format: "password", writeOnly: true },
          url: { type: "string" },
          headers: { type: "array", items: { type: "string" } },
          region: { type: "string" },
        },
        required: ["token"],
      },
    };
    const picked = new LaunchForm([vault], {}, []).withTool("vault");
    const filled = picked.with({
      target: "leak-1",
      inputs: {
        ...picked.values.inputs,
        client_secret: "leak-2",
        mfa_token: "leak-3",
        url: "https://ann:leak-4@example.com/",
        headers: "Authorization: Bearer leak-5-abcdef",
        region: "eu-west-1",
      },
      workflowText: "steps:\n  - tool: api\n    password: leak-6\n",
      workflowInputs: [
        { key: "api_key", value: "leak-7" },
        { key: "link", value: "https://example.com/?token=leak-8" },
        { key: "domain", value: "example.com" },
      ],
    });
    expect(picked.inputFields().map((field) => field.name)).not.toContain("mfa_token");
    const kept = filled.remembered();
    expect(JSON.stringify(kept)).not.toContain("leak-");
    expect(kept.inputs).toMatchObject({ region: "eu-west-1" });
    expect(kept.workflowInputs).toEqual([
      { key: "api_key", value: "" },
      { key: "link", value: "" },
      { key: "domain", value: "example.com" },
    ]);
    // Only what is stored changes: the form still sends what was typed.
    expect(filled.toScanRequest()).toMatchObject({ target: "leak-1", inputs: { client_secret: "leak-2" } });
  });

  it("drops a secret target when another tool is picked, and keeps an ordinary one", () => {
    expect(form().withTool("jwt").with({ target: "not-for-tls" }).withTool("tls").values.target).toBe("");
    expect(form().withTool("nmap").with({ target: "https://ann:hunter2@example.com/" }).withTool("tls").values.target).toBe("");
    expect(form().withTool("nmap").with({ target: "192.0.2.10" }).withTool("tls").values.target).toBe("192.0.2.10");
  });

  it.each(["12345", "123456789", "12 3456", "١٢٣٤٥٦", "123456\n"])("refuses the MFA code %j", (mfa) => {
    expect(fieldsOf(form({ mfa }).withTool("tls").with({ target: "x", mfa }).validate())).toContain("mfa");
  });

  it("keeps hostile text as plain values", () => {
    const hostile = "<script>alert(1)</script>";
    const tools: ToolInfo[] = [
      { ...TOOLS[0]!, name: hostile, summary: hostile, input_schema: { properties: { target: { type: "string", title: hostile } } } },
    ];
    const next = new LaunchForm(tools, {}, []).withTool(hostile).with({ target: hostile });
    expect(next.primaryField()?.label).toBe(hostile);
    expect(next.toScanRequest()).toMatchObject({ tool: hostile, target: hostile });
  });

  it("rejects JSON that does not parse", () => {
    const tools: ToolInfo[] = [
      { ...TOOLS[0]!, name: "j", input_schema: { properties: { body: { type: "object" } }, required: [] } },
    ];
    const next = new LaunchForm(tools, {}, []).withTool("j");
    next.values.inputs.body = "{not json";
    expect(next.validate()[0]?.message).toBe("This field takes JSON, and what is here does not parse.");
    next.values.inputs.body = '{"a": [1, 2]}';
    expect(next.validate()).toEqual([]);
    expect(next.toScanRequest().inputs).toEqual({ body: { a: [1, 2] } });
  });
});
