import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";

import { queryKeys, useClient, useHealth, useRuns, useTools } from "@/api/queries";
import { useAnnounce } from "@/app/announcer";
import { ErrorNote } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Choice } from "@/components/ui/choice";
import { ScopeDraft } from "@/views/scope/ScopeDraft";

import { ChoiceGroup, Section, type PartProps } from "./FormParts";
import { loadLast, saveLast } from "./lastLaunch";
import { LaunchForm, type FieldError, type LaunchValues } from "./LaunchForm";
import { ModelSection } from "./ModelSection";
import { RunSlip } from "./RunSlip";
import { summarise } from "./runSummary";
import { ScopeSection } from "./ScopeSection";
import { inputId } from "./ToolFields";
import { ToolSection } from "./ToolSection";
import { WorkflowSection } from "./WorkflowSection";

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
  const draft = useMemo(() => {
    const saved = ScopeDraft.load();
    return saved.text.trim() ? saved.parse() : null;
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

  // A server that wants a token reports no providers to anonymous callers; that is not "none usable".
  const noProviders = health.isSuccess && Array.isArray(health.data.providers_usable) && usable.length === 0;
  const part: PartProps = { form, update, errors: errorMap };

  return (
    <>
      <PageHeader
        title="Launch a run"
        lede="Run one tool against a target, or a workflow of several. Findings appear on the run page as they arrive."
      />
      {tools.error ? <ErrorNote error={tools.error} className="mb-6" /> : null}
      <form noValidate onSubmit={onSubmit} aria-busy={submitting} className="@container/launch">
        <div className="grid items-start gap-x-10 gap-y-4 @2xl/launch:grid-cols-[minmax(0,1fr)_17.5rem]">
          <div className="@container/fields min-w-0">
            <Section title="What to run">
              {(heading) => (
                <>
                  <ChoiceGroup labelledBy={heading}>
                    <Choice
                      kind="radio"
                      tile
                      id="launch-mode-tool"
                      name="mode"
                      label="One tool"
                      hint="A single scan of one target."
                      checked={v.mode === "tool"}
                      onChange={() => update({ mode: "tool" })}
                    />
                    <Choice
                      kind="radio"
                      tile
                      id="launch-mode-workflow"
                      name="mode"
                      label="A workflow"
                      hint="Several steps from a YAML file."
                      checked={v.mode === "workflow"}
                      onChange={() => update({ mode: "workflow" })}
                    />
                  </ChoiceGroup>
                  {v.mode === "tool" ? (
                    <ToolSection {...part} tools={tools.data ?? []} loading={tools.isPending} finishedRuns={finishedRuns} />
                  ) : (
                    <WorkflowSection {...part} />
                  )}
                </>
              )}
            </Section>
            {v.mode === "tool" ? <ScopeSection {...part} draft={draft} /> : null}
            <ModelSection {...part} noProviders={noProviders} />
          </div>

          <div className="grid gap-4 @2xl/launch:sticky @2xl/launch:top-6">
            {serverError ? (
              <div ref={serverErrorRef} tabIndex={-1} className="focus-visible:outline-none" data-testid="launch-server-error">
                <ErrorNote error={serverError} />
              </div>
            ) : null}
            <RunSlip rows={summarise(form, { draft, runs: runs.data ?? [] })} submitting={submitting} />
          </div>
        </div>
      </form>
    </>
  );
}
