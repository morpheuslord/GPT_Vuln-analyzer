import { Field } from "@/components/ui/field";
import { Input, NativeSelect, Textarea } from "@/components/ui/input";

import type { InputField } from "./LaunchForm";

interface ToolFieldsProps {
  fields: readonly InputField[];
  values: Readonly<Record<string, string | boolean>>;
  errors: ReadonlyMap<string, string>;
  onChange: (name: string, value: string | boolean) => void;
}

/** The control id of a tool input, so the form can move focus to it. */
export function inputId(name: string): string {
  return `launch-input-${name.replace(/[^A-Za-z0-9_-]/g, "_")}`;
}

function hint(field: InputField): string | undefined {
  const parts = [field.description];
  if (field.kind === "integer" || field.kind === "number") {
    if (field.minimum !== undefined && field.maximum !== undefined) parts.push(`From ${field.minimum} to ${field.maximum}.`);
    else if (field.minimum !== undefined) parts.push(`${field.minimum} or more.`);
    else if (field.maximum !== undefined) parts.push(`${field.maximum} or less.`);
  }
  if (field.kind === "list") parts.push("One per line.");
  if (field.kind === "json") parts.push("JSON.");
  const text = parts.filter(Boolean).join(" ");
  return text || undefined;
}

/**
 * The inputs of one tool, drawn from its input schema. Text, numbers, choices, on/off
 * switches and lists each get the plain control for their kind; anything the schema
 * describes in a way this form does not know becomes a JSON box, checked on submit.
 */
export function ToolFields({ fields, values, errors, onChange }: ToolFieldsProps) {
  if (!fields.length) return null;
  return (
    <div className="grid gap-5 sm:grid-cols-2">
      {fields.map((field) => {
        const id = inputId(field.name);
        const error = errors.get(`input.${field.name}`) ?? null;
        const value = values[field.name];
        if (field.kind === "boolean") {
          return (
            <div key={field.name} className="flex items-start gap-2.5 self-end pb-1.5">
              <input
                id={id}
                type="checkbox"
                className="mt-0.5 size-4 accent-[var(--pencil)]"
                checked={value === true}
                onChange={(event) => onChange(field.name, event.target.checked)}
                aria-describedby={field.description ? `${id}-hint` : undefined}
              />
              <div>
                <label htmlFor={id} className="text-sm font-medium text-ink">
                  {field.label}
                </label>
                {field.description ? (
                  <p id={`${id}-hint`} className="text-sm text-graphite">
                    {field.description}
                  </p>
                ) : null}
              </div>
            </div>
          );
        }
        const text = typeof value === "string" ? value : "";
        return (
          <Field
            key={field.name}
            id={id}
            label={field.label}
            hint={hint(field)}
            error={error}
            aside={field.required ? undefined : "optional"}
            className={field.kind === "list" || field.kind === "json" ? "sm:col-span-2" : undefined}
          >
            {(control) =>
              field.kind === "enum" ? (
                <NativeSelect {...control} value={text} onChange={(event) => onChange(field.name, event.target.value)}>
                  {field.required ? null : <option value="">Server default</option>}
                  {field.options.map((option) => (
                    <option key={option} value={option}>
                      {option}
                    </option>
                  ))}
                </NativeSelect>
              ) : field.kind === "list" || field.kind === "json" ? (
                <Textarea
                  {...control}
                  rows={field.kind === "json" ? 5 : 3}
                  spellCheck={false}
                  className="font-mono text-sm"
                  value={text}
                  onChange={(event) => onChange(field.name, event.target.value)}
                />
              ) : (
                <Input
                  {...control}
                  inputMode={field.kind === "integer" ? "numeric" : field.kind === "number" ? "decimal" : undefined}
                  autoComplete="off"
                  spellCheck={false}
                  value={text}
                  onChange={(event) => onChange(field.name, event.target.value)}
                />
              )
            }
          </Field>
        );
      })}
    </div>
  );
}
