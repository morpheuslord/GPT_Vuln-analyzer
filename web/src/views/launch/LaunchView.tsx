import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useNavigate } from "react-router";

import type { LLMMode } from "@/api/contract";
import { queryKeys, useClient, useHealth, useRuns, useTools } from "@/api/queries";
import { useAnnounce } from "@/app/announcer";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect, Textarea } from "@/components/ui/input";
import { providerLabel } from "@/domain/providers";
import { cn } from "@/lib/cn";
import { ScopeDraft } from "@/views/scope/ScopeDraft";

import { KNOWN_PROVIDERS, LaunchForm, type FieldError, type LaunchValues } from "./LaunchForm";
import { inputId, ToolFields } from "./ToolFields";

export const LAST_LAUNCH_KEY = "gva.launch.last";

const LLM_MODES: { value: LLMMode; label: string; hint: string }[] = [
  {
    value: "blind-reveal",
    label: "Blind, then reveal",
    hint: "Each model reads the evidence first, then sees the measured result. Disagreements show.",
  },
  { value: "seeded", label: "Seeded", hint: "Models see the measured result from the start. Cheaper, less independent." },
  { value: "off", label: "Off", hint: "Measured results only. No model is called." },
];

const TIER_TEXT: Record<string, string> = {
  passive: "Passive: reads data you give it, contacts nothing.",
  safe_active: "Safe active: benign contact with targets in scope.",
  intrusive: "Intrusive: sends probes that may be noticed or change state.",
};

/** Control ids for the fields that are not tool inputs, used to move focus to an error. */
const CONTROL_IDS: Record<string, string> = {
  tool: "launch-tool",
  target: "launch-target",
  scope: "launch-scope-draft",
  findings: "launch-findings",
  intrusive: "launch-intrusive",
  workflow: "launch-workflow",
  workflowPath: "launch-workflow-path",
  workflowInputs: "launch-winput-key-0",
  providers: "launch-providers",
  mfa: "launch-mfa",
};

function controlId(field: string): string {
  return field.startsWith("input.") ? inputId(field.slice("input.".length)) : (CONTROL_IDS[field] ?? "launch-tool");
}

/** The last launch's non-secret values, so repeating a run needs no retyping (WCAG 3.3.7). */
function loadLast(): Partial<LaunchValues> {
  try {
    const raw = window.sessionStorage.getItem(LAST_LAUNCH_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return {};
    const values = { ...(parsed as Partial<LaunchValues>) };
    delete values.mfa;
    return values;
  } catch {
    return {};
  }
}

function saveLast(form: LaunchForm): void {
  try {
    window.sessionStorage.setItem(LAST_LAUNCH_KEY, JSON.stringify(form.remembered()));
  } catch {
    // Not remembered; the run still starts.
  }
}

interface FieldsetProps {
  legend: ReactNode;
  error?: string;
  errorId?: string;
  children: ReactNode;
  className?: string;
}

function Fieldset({ legend, error, errorId, children, className }: FieldsetProps) {
  return (
    <fieldset className={cn("grid gap-2.5", className)} aria-describedby={error ? errorId : undefined}>
      <legend className="mb-1 text-sm font-medium text-ink">{legend}</legend>
      {children}
      {error ? (
        <p id={errorId} className="text-sm text-sev-critical">
          <span className="font-semibold">Fix this: </span>
          {error}
        </p>
      ) : null}
    </fieldset>
  );
}

interface ChoiceProps {
  id: string;
  name: string;
  checked: boolean;
  onChange: () => void;
  label: ReactNode;
  hint?: ReactNode;
}

function Choice({ id, name, checked, onChange, label, hint }: ChoiceProps) {
  return (
    <div className="flex items-start gap-2.5">
      <input
        id={id}
        type="radio"
        name={name}
        checked={checked}
        onChange={onChange}
        className="mt-0.5 size-4 accent-[var(--pencil)]"
        aria-describedby={hint ? `${id}-hint` : undefined}
      />
      <div>
        <label htmlFor={id} className="text-base text-ink">
          {label}
        </label>
        {hint ? (
          <p id={`${id}-hint`} className="text-sm text-graphite">
            {hint}
          </p>
        ) : null}
      </div>
    </div>
  );
}

const linkClass = "text-pencil underline underline-offset-[3px]";

/** Start a tool scan or a workflow run, then follow it on the run page. */
export function LaunchView() {
  const client = useClient();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const announce = useAnnounce();
  const tools = useTools();
  const health = useHealth();
  const runs = useRuns();
  const [patch, setPatch] = useState<Partial<LaunchValues>>(loadLast);
  const [errors, setErrors] = useState<FieldError[]>([]);
  const [serverError, setServerError] = useState<Error | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const serverErrorRef = useRef<HTMLDivElement>(null);
  const draftParse = useMemo(() => {
    const draft = ScopeDraft.load();
    return draft.text.trim() ? draft.parse() : null;
  }, []);

  const usable = useMemo(() => health.data?.providers_usable ?? [], [health.data]);
  const form = useMemo(() => new LaunchForm(tools.data ?? [], patch, usable), [tools.data, patch, usable]);
  const v = form.values;
  const errorMap = useMemo(() => new Map(errors.map((error) => [error.field, error.message])), [errors]);
  const finishedRuns = (runs.data ?? []).filter((run) => run.state === "succeeded" || run.state === "failed");

  const update = (changes: Partial<LaunchValues>) => setPatch((previous) => ({ ...previous, ...changes }));

  // Focus moves only once React has drawn the result of a submit, so the field or message it lands
  // on exists and its error text is read out with it. Both change only when the form is submitted.
  useEffect(() => {
    const first = errors[0];
    if (first) document.getElementById(controlId(first.field))?.focus();
  }, [errors]);
  useEffect(() => {
    if (serverError) serverErrorRef.current?.focus();
  }, [serverError]);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setServerError(null);
    const useDraft = v.mode === "tool" && v.scopeChoice === "draft";
    const scope = useDraft ? ScopeDraft.load().parse() : null;
    const problems = form.validate(scope);
    setErrors(problems);
    if (problems.length) {
      announce(problems.length === 1 ? "One field needs fixing." : `${problems.length} fields need fixing.`, "assertive");
      return;
    }
    const sent = form;
    // The MFA code goes out once, in this request, and is forgotten right away.
    update({ mfa: "" });
    setSubmitting(true);
    try {
      const accepted =
        sent.mode === "tool"
          ? await client.startScan(sent.toScanRequest(scope?.ok ? scope.value : null))
          : await client.startWorkflow(sent.toWorkflowRequest());
      saveLast(sent);
      void queryClient.invalidateQueries({ queryKey: queryKeys.runs });
      navigate(`/runs/${encodeURIComponent(accepted.run_id)}`);
    } catch (error) {
      setServerError(error instanceof Error ? error : new Error(String(error)));
    } finally {
      setSubmitting(false);
    }
  }

  const tool = form.tool;
  const primary = form.primaryField();
  // A server that wants a token reports no providers to anonymous callers; that is not "none usable".
  const noProviders = health.isSuccess && Array.isArray(health.data.providers_usable) && usable.length === 0;
  const draftHint =
    draftParse === null ? (
      <>
        No draft yet. Write one on the <a className={linkClass} href="#/scope">Scope</a> page.
      </>
    ) : draftParse.ok ? (
      "The draft from the Scope page is sent with this run and checked again by the server."
    ) : (
      <>
        The draft has {draftParse.errors.length === 1 ? "one problem" : `${draftParse.errors.length} problems`}. Fix it on the{" "}
        <a className={linkClass} href="#/scope">Scope</a> page.
      </>
    );

  return (
    <>
      <PageHeader
        title="Launch a run"
        lede="Run one tool against a target, or a workflow of several. Findings appear on the run page as they arrive."
      />
      {tools.error ? <ErrorNote error={tools.error} className="mb-6" /> : null}
      <form noValidate onSubmit={onSubmit} className="grid max-w-[52rem] gap-8" aria-busy={submitting}>
        <Fieldset legend="What to run">
          <div className="flex flex-wrap gap-x-8 gap-y-2">
            <Choice id="launch-mode-tool" name="mode" label="One tool" checked={v.mode === "tool"} onChange={() => update({ mode: "tool" })} />
            <Choice
              id="launch-mode-workflow"
              name="mode"
              label="A workflow"
              checked={v.mode === "workflow"}
              onChange={() => update({ mode: "workflow" })}
            />
          </div>
        </Fieldset>

        {v.mode === "tool" ? (
          <section aria-label="Tool" className="grid gap-5 border-t border-rule pt-6">
            <Field
              id="launch-tool"
              label="Tool"
              error={errorMap.get("tool") ?? null}
              hint={tool ? `${tool.summary} ${TIER_TEXT[tool.tier] ?? ""}` : tools.isPending ? "Loading the server's tools." : undefined}
            >
              {(control) => (
                <NativeSelect {...control} value={v.tool} onChange={(event) => {
                    const next = form.withTool(event.target.value).values;
                    update({ tool: next.tool, inputs: next.inputs, allowIntrusive: false, findingsRunId: "" });
                  }}>
                  <option value="">Choose a tool</option>
                  {(tools.data ?? []).map((item) => (
                    <option key={item.name} value={item.name} disabled={item.status !== "ok"}>
                      {item.status === "ok" ? item.name : `${item.name} (cannot run: ${item.status})`}
                    </option>
                  ))}
                </NativeSelect>
              )}
            </Field>

            {primary ? (
              <Field
                id="launch-target"
                label={primary.name === "target" ? "Target" : `Target (${primary.label.toLowerCase()})`}
                hint={primary.description || "A host, IP, CIDR or URL inside your scope."}
                error={errorMap.get("target") ?? null}
              >
                {(control) => (
                  <Input
                    {...control}
                    autoComplete="off"
                    spellCheck={false}
                    className="font-mono text-sm"
                    value={v.target}
                    onChange={(event) => update({ target: event.target.value })}
                  />
                )}
              </Field>
            ) : null}

            <ToolFields
              fields={form.inputFields()}
              values={v.inputs}
              errors={errorMap}
              onChange={(name, value) => update({ inputs: { ...v.inputs, [name]: value } })}
            />

            {tool?.consumes_findings ? (
              <Field
                id="launch-findings"
                label="Findings to read"
                hint="This tool works on the findings of an earlier run."
                error={errorMap.get("findings") ?? null}
              >
                {(control) => (
                  <NativeSelect {...control} value={v.findingsRunId} onChange={(event) => update({ findingsRunId: event.target.value })}>
                    <option value="">Choose a finished run</option>
                    {finishedRuns.map((run) => (
                      <option key={run.run_id} value={run.run_id}>
                        {run.name} ({run.run_id})
                      </option>
                    ))}
                  </NativeSelect>
                )}
              </Field>
            ) : null}

            <Fieldset legend="Scope" error={errorMap.get("scope")} errorId="launch-scope-error">
              <Choice
                id="launch-scope-none"
                name="scope"
                label="Single target, no scope file"
                hint="The server builds a one-target scope from the target above."
                checked={v.scopeChoice === "none"}
                onChange={() => update({ scopeChoice: "none" })}
              />
              <Choice
                id="launch-scope-draft"
                name="scope"
                label="Use my scope draft"
                hint={draftHint}
                checked={v.scopeChoice === "draft"}
                onChange={() => update({ scopeChoice: "draft" })}
              />
            </Fieldset>

            {form.requiresIntrusiveConsent() ? (
              <div className="grid gap-1">
                <div className="flex items-start gap-2.5">
                  <input
                    id="launch-intrusive"
                    type="checkbox"
                    className="mt-0.5 size-4 accent-[var(--pencil)]"
                    checked={v.allowIntrusive}
                    onChange={(event) => update({ allowIntrusive: event.target.checked })}
                    aria-invalid={errorMap.has("intrusive") || undefined}
                    aria-describedby={errorMap.has("intrusive") ? "launch-intrusive-error launch-intrusive-hint" : "launch-intrusive-hint"}
                  />
                  <div>
                    <label htmlFor="launch-intrusive" className="text-base font-medium text-ink">
                      Allow intrusive probes
                    </label>
                    <p id="launch-intrusive-hint" className="text-sm text-graphite">
                      Sends intrusive probes. Needs allow_intrusive in the scope file too.
                    </p>
                  </div>
                </div>
                {errorMap.has("intrusive") ? (
                  <p id="launch-intrusive-error" className="text-sm text-sev-critical">
                    <span className="font-semibold">Fix this: </span>
                    {errorMap.get("intrusive")}
                  </p>
                ) : null}
              </div>
            ) : null}
          </section>
        ) : (
          <section aria-label="Workflow" className="grid gap-5 border-t border-rule pt-6">
            <Fieldset legend="Workflow source">
              <div className="flex flex-wrap gap-x-8 gap-y-2">
                <Choice
                  id="launch-wsource-text"
                  name="wsource"
                  label="Paste YAML"
                  checked={v.workflowSource === "text"}
                  onChange={() => update({ workflowSource: "text" })}
                />
                <Choice
                  id="launch-wsource-path"
                  name="wsource"
                  label="A file on the server"
                  checked={v.workflowSource === "path"}
                  onChange={() => update({ workflowSource: "path" })}
                />
              </div>
            </Fieldset>
            {v.workflowSource === "text" ? (
              <Field
                id="launch-workflow"
                label="Workflow YAML"
                error={errorMap.get("workflow") ?? null}
                hint="The server checks the workflow and its scope before any step runs."
              >
                {(control) => (
                  <Textarea
                    {...control}
                    rows={12}
                    spellCheck={false}
                    className="font-mono text-sm"
                    value={v.workflowText}
                    onChange={(event) => update({ workflowText: event.target.value })}
                  />
                )}
              </Field>
            ) : (
              <Field
                id="launch-workflow-path"
                label="Workflow file"
                error={errorMap.get("workflowPath") ?? null}
                hint="A .yml or .yaml file under the folder gva serve was started in."
              >
                {(control) => (
                  <Input
                    {...control}
                    spellCheck={false}
                    autoComplete="off"
                    className="font-mono text-sm"
                    placeholder="workflows/external.yaml"
                    value={v.workflowPath}
                    onChange={(event) => update({ workflowPath: event.target.value })}
                  />
                )}
              </Field>
            )}
            <Fieldset legend="Inputs" error={errorMap.get("workflowInputs")} errorId="launch-winputs-error">
              <p className="text-sm text-graphite">Override the workflow's default inputs. Leave this empty to use its defaults.</p>
              {v.workflowInputs.map((row, index) => (
                <div key={`row-${index}`} className="flex flex-wrap items-end gap-2">
                  <div className="grid gap-1">
                    <label htmlFor={`launch-winput-key-${index}`} className="text-sm text-graphite">
                      Name {index + 1}
                    </label>
                    <Input
                      id={`launch-winput-key-${index}`}
                      className="w-48 font-mono text-sm"
                      value={row.key}
                      spellCheck={false}
                      onChange={(event) =>
                        update({ workflowInputs: v.workflowInputs.map((item, i) => (i === index ? { ...item, key: event.target.value } : item)) })
                      }
                    />
                  </div>
                  <div className="grid min-w-48 flex-1 gap-1">
                    <label htmlFor={`launch-winput-value-${index}`} className="text-sm text-graphite">
                      Value {index + 1}
                    </label>
                    <Input
                      id={`launch-winput-value-${index}`}
                      className="font-mono text-sm"
                      value={row.value}
                      spellCheck={false}
                      onChange={(event) =>
                        update({ workflowInputs: v.workflowInputs.map((item, i) => (i === index ? { ...item, value: event.target.value } : item)) })
                      }
                    />
                  </div>
                  <Button variant="ghost" onClick={() => update({ workflowInputs: v.workflowInputs.filter((_, i) => i !== index) })}>
                    Remove input {index + 1}
                  </Button>
                </div>
              ))}
              <div>
                <Button size="sm" onClick={() => update({ workflowInputs: [...v.workflowInputs, { key: "", value: "" }] })}>
                  Add an input
                </Button>
              </div>
            </Fieldset>
          </section>
        )}

        <section aria-label="Model analysis" className="grid gap-5 border-t border-rule pt-6">
          <Fieldset legend="Model analysis">
            {noProviders ? (
              <Note title="Off">No provider is usable on this server, so the run uses measured results only.</Note>
            ) : (
              LLM_MODES.map((mode) => (
                <Choice
                  key={mode.value}
                  id={`launch-llm-${mode.value}`}
                  name="llm"
                  label={mode.label}
                  hint={mode.hint}
                  checked={v.llmMode === mode.value}
                  onChange={() => update({ llmMode: mode.value })}
                />
              ))
            )}
          </Fieldset>
          <Fieldset legend="Providers" error={errorMap.get("providers")} errorId="launch-providers-error">
            <div id="launch-providers" tabIndex={-1} className="flex flex-wrap gap-x-6 gap-y-2 focus-visible:outline-none">
              {KNOWN_PROVIDERS.map((name) => {
                const isUsable = usable.includes(name);
                const id = `launch-provider-${name}`;
                return (
                  <div key={name} className="flex items-start gap-2">
                    <input
                      id={id}
                      type="checkbox"
                      className="mt-0.5 size-4 accent-[var(--pencil)]"
                      disabled={!isUsable || v.llmMode === "off"}
                      checked={isUsable && v.providers.includes(name)}
                      aria-describedby={isUsable ? undefined : `${id}-hint`}
                      onChange={(event) =>
                        update({
                          providers: event.target.checked
                            ? [...v.providers.filter((item) => item !== name), name]
                            : v.providers.filter((item) => item !== name),
                        })
                      }
                    />
                    <div>
                      <label htmlFor={id} className={cn("text-base", isUsable ? "text-ink" : "text-graphite")}>
                        {providerLabel(name)}
                      </label>
                      {isUsable ? null : (
                        <p id={`${id}-hint`} className="text-sm text-graphite">
                          Not usable on this server
                        </p>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </Fieldset>
          <Field
            id="launch-mfa"
            label="MFA code"
            aside="optional"
            hint="Only for cloud sources that ask for one. Sent once with this run and not kept."
            error={errorMap.get("mfa") ?? null}
            className="max-w-64"
          >
            {(control) => (
              <Input
                {...control}
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={8}
                className="font-mono"
                value={v.mfa}
                onChange={(event) => update({ mfa: event.target.value.trim() })}
              />
            )}
          </Field>
        </section>

        {serverError ? (
          <div ref={serverErrorRef} tabIndex={-1} className="focus-visible:outline-none" data-testid="launch-server-error">
            <ErrorNote error={serverError} />
          </div>
        ) : null}

        <div className="flex items-center gap-3 border-t border-rule pt-6">
          <Button type="submit" variant="primary" disabled={submitting}>
            {submitting ? "Starting the run" : "Start run"}
          </Button>
        </div>
      </form>
    </>
  );
}
