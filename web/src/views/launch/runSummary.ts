import type { LLMMode, RunStatus } from "@/api/contract";
import { providerLabel } from "@/domain/providers";
import type { ScopeParse } from "@/views/scope/ScopeDraft";

import type { InputField, LaunchForm } from "./LaunchForm";

/** One thing the run is told. `code` is set in mono, `missing` in grey. */
export interface SlipLine {
  /** What the value belongs to, when a row lists several. */
  name?: string;
  text: string;
  look?: "code" | "missing";
}

export interface SlipRow {
  label: string;
  lines: SlipLine[];
}

interface Context {
  /** The checked scope draft, or null when there is none. */
  draft: ScopeParse | null;
  runs: readonly RunStatus[];
}

/** More changed inputs than this are counted, so the slip stays short enough to sit beside the form. */
const MAX_INPUTS = 8;

const CONTACT: Record<string, string> = { passive: "Passive", safe_active: "Safe active", intrusive: "Intrusive" };

const MODES: Record<LLMMode, string> = { "blind-reveal": "Blind, then reveal", seeded: "Seeded", off: "Off, measured results only" };

const HIDDEN = "Entered, not shown";

/** A web address can carry a sign-in or a signed link. Those parts stay in the field they were typed in. */
export function withoutSecrets(text: string): string {
  return text
    .replace(/(\/\/)[^/?#\s]*@/g, "$1***@")
    .replace(/([?&#;][^=&#\s]*(?:token|secret|password|passwd|signature|credential|key|sig|auth|code)[^=&#\s]*=)[^&#\s]*/gi, "$1***");
}

function count(total: number, one: string, many: string): string {
  return `${total} ${total === 1 ? one : many}`;
}

/** "A", "A and B" or "A, B and C". */
function joined(names: readonly string[]): string {
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

function inputLine(field: InputField, value: string | boolean | undefined): SlipLine {
  const name = field.label;
  if (field.kind === "boolean") return { name, text: value === true ? "on" : "off" };
  if (field.secret) return { name, text: HIDDEN };
  const text = typeof value === "string" ? value.trim() : "";
  // Lists and JSON may hold anything, credentials too, so the slip says only that they are there.
  if (field.kind === "list") return { name, text: count(text.split("\n").filter((line) => line.trim()).length, "entry", "entries") };
  if (field.kind === "json") return { name, text: "your JSON" };
  return { name, text: withoutSecrets(text), look: "code" };
}

function toolRows(form: LaunchForm, { draft, runs }: Context): SlipRow[] {
  const { tool, values } = form;
  const rows: SlipRow[] = [{ label: "Tool", lines: [tool ? { text: tool.name } : { text: "None chosen", look: "missing" }] }];
  if (tool) {
    const contact = CONTACT[tool.tier] ?? tool.tier;
    const consent = values.allowIntrusive ? "allowed for this run" : "not allowed yet";
    rows.push({ label: "Contact", lines: [{ text: form.requiresIntrusiveConsent() ? `${contact}, ${consent}` : contact }] });

    const primary = form.primaryField();
    const target = values.target.trim();
    if (primary) {
      const line: SlipLine = !target
        ? { text: "Not entered yet", look: "missing" }
        : primary.secret
          ? { text: HIDDEN }
          : { text: withoutSecrets(target), look: "code" };
      rows.push({ label: "Target", lines: [line] });
    }

    if (form.inputFields().length) {
      const changed = form.changedInputs();
      const lines = changed.slice(0, MAX_INPUTS).map((field) => inputLine(field, values.inputs[field.name]));
      if (changed.length > MAX_INPUTS) lines.push({ text: `and ${changed.length - MAX_INPUTS} more` });
      rows.push({ label: "Inputs", lines: lines.length ? lines : [{ text: "Tool defaults" }] });
    }

    if (tool.consumes_findings) {
      const run = runs.find((item) => item.run_id === values.findingsRunId);
      rows.push({
        label: "Findings from",
        lines: values.findingsRunId
          ? [...(run ? [{ text: run.name }] : []), { text: values.findingsRunId, look: "code" }]
          : [{ text: "No run chosen", look: "missing" }],
      });
    }
  }
  rows.push({ label: "Scope", lines: [scopeLine(form, draft)] });
  return rows;
}

function scopeLine(form: LaunchForm, draft: ScopeParse | null): SlipLine {
  if (form.values.scopeChoice === "none") return { text: "Single target" };
  if (!draft) return { text: "Your scope draft, not written yet", look: "missing" };
  return { text: draft.ok ? "Your scope draft" : `Your scope draft, ${count(draft.errors.length, "problem", "problems")} to fix` };
}

function workflowRows(form: LaunchForm): SlipRow[] {
  const { workflowSource, workflowText, workflowPath, workflowInputs } = form.values;
  const path = workflowPath.trim();
  const source: SlipLine =
    workflowSource === "text"
      ? workflowText.trim()
        ? { text: `Pasted YAML, ${count(workflowText.trimEnd().split("\n").length, "line", "lines")}` }
        : { text: "Nothing pasted yet", look: "missing" }
      : path
        ? { text: path, look: "code" }
        : { text: "No file named yet", look: "missing" };
  // Names only: a workflow input can be anything, and nothing says which of them are secret.
  const names = workflowInputs.map((row) => row.key.trim()).filter(Boolean);
  const inputs: SlipLine[] = names.length
    ? [{ text: `Sets ${joined(names.slice(0, MAX_INPUTS))}${names.length > MAX_INPUTS ? `, and ${names.length - MAX_INPUTS} more` : ""}` }]
    : [{ text: "Workflow defaults" }];
  return [
    { label: "Workflow", lines: [source] },
    { label: "Inputs", lines: inputs },
  ];
}

function modelLine(form: LaunchForm): SlipLine {
  const mode = MODES[form.values.llmMode] ?? form.values.llmMode;
  if (form.values.llmMode === "off") return { text: mode };
  const providers = form.chosenProviders().map(providerLabel);
  return { text: providers.length ? `${mode}, with ${joined(providers)}` : `${mode}, no provider chosen` };
}

/**
 * What the Start button will send, in words. It says that an MFA code or a secret is there and
 * never what it is, because the slip stays on screen long after the field has scrolled away.
 */
export function summarise(form: LaunchForm, context: Context): SlipRow[] {
  const rows = form.mode === "tool" ? toolRows(form, context) : workflowRows(form);
  rows.push({ label: "Models", lines: [modelLine(form)] });
  if (form.values.mfa) rows.push({ label: "MFA code", lines: [{ text: HIDDEN }] });
  return rows;
}
