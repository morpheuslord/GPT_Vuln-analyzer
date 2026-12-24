import { describe, expect, it } from "vitest";

import type { ToolInfo } from "@/api/contract";
import { withoutSecrets } from "@/domain/secrets";
import { TOOLS } from "@/mocks/fixtures";
import { ScopeDraft } from "@/views/scope/ScopeDraft";

import { LaunchForm, type LaunchValues } from "./LaunchForm";
import { summarise } from "./runSummary";

const VAULT: ToolInfo = {
  name: "vault",
  summary: "Takes every kind of input.",
  tier: "passive",
  status: "ok",
  input_schema: {
    type: "object",
    properties: {
      token: { type: "string", title: "Token", format: "password", writeOnly: true },
      client_secret: { anyOf: [{ type: "string", format: "password", writeOnly: true }, { type: "null" }], title: "Client secret" },
      note: { type: "string", title: "Note" },
      headers: { type: "array", title: "Headers", items: { type: "string" } },
      limits: { type: "object", title: "Limits" },
      spec_url: { type: "string", title: "Spec URL" },
    },
    required: ["token"],
  },
};

function rows(tool: string, values: Partial<LaunchValues> = {}, inputs: LaunchValues["inputs"] = {}, scope: string | null = null) {
  const picked = new LaunchForm([...TOOLS, VAULT], {}, ["claude", "ollama"]).withTool(tool);
  const form = picked.with({ ...values, inputs: { ...picked.values.inputs, ...inputs } });
  const summary = summarise(form, { draft: scope === null ? null : new ScopeDraft(scope).parse(), runs: [] });
  return Object.fromEntries(
    summary.map((row) => [row.label, row.lines.map((line) => [line.name, line.text].filter(Boolean).join(" ")).join("; ")]),
  );
}

describe("summarise", () => {
  it("names the tool, how it makes contact, the target, the scope and the models", () => {
    expect(rows("nmap", { target: " 192.0.2.10 " })).toEqual({
      Tool: "nmap",
      Contact: "Safe active",
      Target: "192.0.2.10",
      Inputs: "Tool defaults",
      Scope: "Single target",
      Models: "Blind, then reveal, with Claude and Ollama (local)",
    });
  });

  it("says what is still missing", () => {
    expect(rows("")).toEqual({ Tool: "None chosen", Scope: "Single target", Models: "Blind, then reveal, with Claude and Ollama (local)" });
    expect(rows("nmap", { providers: [] })).toMatchObject({ Target: "Not entered yet", Models: "Blind, then reveal, no provider chosen" });
    expect(rows("score")).toMatchObject({ "Findings from": "No run chosen" });
    expect(rows("api")).toMatchObject({ Contact: "Intrusive, not allowed yet" });
    expect(rows("api", { allowIntrusive: true })).toMatchObject({ Contact: "Intrusive, allowed for this run" });
  });

  it("follows the scope draft", () => {
    const draft: Partial<LaunchValues> = { scopeChoice: "draft" };
    expect(rows("nmap", draft)).toMatchObject({ Scope: "Your scope draft, not written yet" });
    expect(rows("nmap", draft, {}, "allow:\n  domains: [example.com]\n")).toMatchObject({ Scope: "Your scope draft" });
    expect(rows("nmap", draft, {}, "nope: 1\n")).toMatchObject({ Scope: "Your scope draft, 1 problem to fix" });
  });

  it("lists only the inputs that were changed", () => {
    expect(rows("nmap", {}, { ports: "80,443", service_detection: false })).toMatchObject({ Inputs: "Ports 80,443; Service detection off" });
  });

  it("describes a workflow by its source and the inputs it overrides, without their values", () => {
    const workflowInputs = [
      { key: "target", value: "example.com" },
      { key: "db_pass", value: "hunter2" },
      { key: "", value: "" },
    ];
    expect(rows("", { mode: "workflow", workflowText: "name: eas\nsteps: []\n", llmMode: "off" })).toEqual({
      Workflow: "Pasted YAML, 2 lines",
      Inputs: "Workflow defaults",
      Models: "Off, measured results only",
    });
    expect(rows("", { mode: "workflow", workflowSource: "path", workflowPath: "workflows/a.yaml", workflowInputs })).toMatchObject({
      Workflow: "workflows/a.yaml",
      Inputs: "Sets target and db_pass",
    });
  });

  it("never repeats an MFA code or a secret", () => {
    const shown = rows(
      "vault",
      { target: "eyJ-secret-1", mfa: "123456" },
      {
        client_secret: "654321",
        note: "Bearer secret-6-abcdef",
        headers: "Authorization: Bearer secret-2\nAccept: */*",
        limits: '{"password": "secret-3"}',
        spec_url: "https://ann:secret-4@example.com/spec.json?v=2&X-Amz-Signature=secret-5",
      },
    );
    expect(shown).toMatchObject({
      Target: "Entered, not shown",
      "MFA code": "Entered, not shown",
      Inputs:
        "Client secret Entered, not shown; Note Entered, not shown; Headers 2 entries; Limits your JSON; Spec URL https://***@example.com/spec.json?v=2&X-Amz-Signature=***",
    });
    expect(JSON.stringify(shown)).not.toMatch(/secret-|123456|654321/);
  });

  it("leaves ordinary targets as they were typed", () => {
    for (const target of ["192.0.2.0/24", "https://shop.example.com/a?page=2", "s3://logs/2026/", "2001:db8::1"]) {
      expect(withoutSecrets(target)).toBe(target);
    }
  });
});
