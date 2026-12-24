import { PlusIcon } from "@phosphor-icons/react";

import { CodeArea } from "@/components/CodeArea";
import { Button } from "@/components/ui/button";
import { Choice } from "@/components/ui/choice";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { isSecretName } from "@/domain/secrets";

import { ChoiceGroup, type PartProps } from "./FormParts";
import type { WorkflowInput } from "./LaunchForm";

interface InputRowProps {
  row: WorkflowInput;
  index: number;
  onChange: (changes: Partial<WorkflowInput>) => void;
  onRemove: () => void;
}

/** One override: the input's name, its value, and a way to drop it. */
function InputRow({ row, index, onChange, onRemove }: InputRowProps) {
  const number = index + 1;
  return (
    <div className="flex flex-wrap items-end gap-2">
      <Field id={`launch-winput-key-${index}`} label={`Name ${number}`} className="min-w-36 flex-1">
        {(control) => (
          <Input
            {...control}
            className="font-mono text-sm"
            value={row.key}
            spellCheck={false}
            autoComplete="off"
            onChange={(event) => onChange({ key: event.target.value })}
          />
        )}
      </Field>
      <Field id={`launch-winput-value-${index}`} label={`Value ${number}`} className="min-w-36 flex-2">
        {(control) => (
          <Input
            {...control}
            type={isSecretName(row.key) ? "password" : "text"}
            className="font-mono text-sm"
            value={row.value}
            spellCheck={false}
            autoComplete="off"
            onChange={(event) => onChange({ value: event.target.value })}
          />
        )}
      </Field>
      <Button variant="ghost" onClick={onRemove}>
        Remove input {number}
      </Button>
    </div>
  );
}

/** Where the workflow comes from, and the inputs to change in it. */
export function WorkflowSection({ form, update, errors }: PartProps) {
  const { workflowSource, workflowText, workflowPath, workflowInputs } = form.values;
  return (
    <>
      <ChoiceGroup legend="Workflow source">
        <Choice
          kind="radio"
          tile
          id="launch-wsource-text"
          name="wsource"
          label="Paste YAML"
          checked={workflowSource === "text"}
          onChange={() => update({ workflowSource: "text" })}
        />
        <Choice
          kind="radio"
          tile
          id="launch-wsource-path"
          name="wsource"
          label="A file on the server"
          checked={workflowSource === "path"}
          onChange={() => update({ workflowSource: "path" })}
        />
      </ChoiceGroup>

      {workflowSource === "text" ? (
        <Field
          id="launch-workflow"
          label="Workflow YAML"
          error={errors.get("workflow") ?? null}
          hint="The server checks the workflow and its scope before any step runs."
        >
          {(control) => (
            <CodeArea {...control} rows={12} value={workflowText} onChange={(event) => update({ workflowText: event.target.value })} />
          )}
        </Field>
      ) : (
        <Field
          id="launch-workflow-path"
          label="Workflow file"
          error={errors.get("workflowPath") ?? null}
          hint="A .yml or .yaml file under the folder gva serve was started in."
        >
          {(control) => (
            <Input
              {...control}
              spellCheck={false}
              autoComplete="off"
              className="font-mono text-sm"
              placeholder="workflows/external.yaml"
              value={workflowPath}
              onChange={(event) => update({ workflowPath: event.target.value })}
            />
          )}
        </Field>
      )}

      <ChoiceGroup legend="Inputs" error={errors.get("workflowInputs")} errorId="launch-winputs-error" className="grid gap-3">
        <p className="-mt-1.5 text-sm text-graphite">Override the workflow's default inputs. Leave this empty to use its defaults.</p>
        {workflowInputs.map((row, index) => (
          <InputRow
            key={`row-${index}`}
            row={row}
            index={index}
            onChange={(changes) => update({ workflowInputs: workflowInputs.map((item, i) => (i === index ? { ...item, ...changes } : item)) })}
            onRemove={() => update({ workflowInputs: workflowInputs.filter((_, i) => i !== index) })}
          />
        ))}
        <div>
          <Button size="sm" onClick={() => update({ workflowInputs: [...workflowInputs, { key: "", value: "" }] })}>
            <PlusIcon size={16} weight="bold" aria-hidden="true" />
            Add an input
          </Button>
        </div>
      </ChoiceGroup>
    </>
  );
}
