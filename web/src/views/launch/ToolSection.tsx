import type { RunStatus, ToolInfo } from "@/api/contract";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";

import type { PartProps } from "./FormParts";
import { SECRET_HINT, ToolFields } from "./ToolFields";

const TIER_TEXT: Record<string, string> = {
  passive: "Passive: reads data you give it, contacts nothing.",
  safe_active: "Safe active: benign contact with targets in scope.",
  intrusive: "Intrusive: sends probes that may be noticed or change state.",
};

interface ToolSectionProps extends PartProps {
  tools: readonly ToolInfo[];
  loading: boolean;
  /** Runs whose findings a tool such as score can read. */
  finishedRuns: readonly RunStatus[];
}

/** Which tool, what it looks at, and the tool's own inputs. */
export function ToolSection({ form, update, errors, tools, loading, finishedRuns }: ToolSectionProps) {
  const { values, tool } = form;
  const primary = form.primaryField();
  return (
    <>
      <Field
        id="launch-tool"
        label="Tool"
        error={errors.get("tool") ?? null}
        hint={tool ? `${tool.summary} ${TIER_TEXT[tool.tier] ?? ""}` : loading ? "Loading the server's tools." : undefined}
      >
        {(control) => (
          <NativeSelect
            {...control}
            value={values.tool}
            onChange={(event) => {
              const next = form.withTool(event.target.value).values;
              update({ tool: next.tool, target: next.target, inputs: next.inputs, allowIntrusive: false, findingsRunId: "" });
            }}
          >
            <option value="">Choose a tool</option>
            {tools.map((item) => (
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
          hint={[primary.description || (primary.secret ? "" : "A host, IP, CIDR or URL inside your scope."), primary.secret ? SECRET_HINT : ""].filter(Boolean).join(" ")}
          error={errors.get("target") ?? null}
        >
          {(control) => (
            <Input
              {...control}
              type={primary.secret ? "password" : "text"}
              autoComplete="off"
              spellCheck={false}
              className="font-mono text-sm"
              value={values.target}
              onChange={(event) => update({ target: event.target.value })}
            />
          )}
        </Field>
      ) : null}

      <ToolFields
        fields={form.inputFields()}
        values={values.inputs}
        errors={errors}
        onChange={(name, value) => update({ inputs: { ...values.inputs, [name]: value } })}
      />

      {tool?.consumes_findings ? (
        <Field
          id="launch-findings"
          label="Findings to read"
          hint="This tool works on the findings of an earlier run."
          error={errors.get("findings") ?? null}
        >
          {(control) => (
            <NativeSelect {...control} value={values.findingsRunId} onChange={(event) => update({ findingsRunId: event.target.value })}>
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
    </>
  );
}
