import { Choice } from "@/components/ui/choice";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect, Textarea } from "@/components/ui/input";
import { cn } from "@/lib/cn";

import { tilesClass } from "./FormParts";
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

/** Said under every field the server marks as secret. */
export const SECRET_HINT = "Hidden as you type, sent with this run and not kept.";

function hint(field: InputField): string | undefined {
  const parts = [field.description];
  if (field.kind === "integer" || field.kind === "number") {
    if (field.minimum !== undefined && field.maximum !== undefined) parts.push(`From ${field.minimum} to ${field.maximum}.`);
    else if (field.minimum !== undefined) parts.push(`${field.minimum} or more.`);
    else if (field.maximum !== undefined) parts.push(`${field.maximum} or less.`);
  }
  if (field.kind === "list") parts.push("One per line.");
  if (field.kind === "json") parts.push("JSON.");
  if (field.secret) parts.push(SECRET_HINT);
  const text = parts.filter(Boolean).join(" ");
  return text || undefined;
}

interface TypedFieldProps {
  field: InputField;
  value: string | boolean | undefined;
  error: string | null;
  onChange: (value: string) => void;
}

/** One input that takes text: a list or JSON box over the full width, a choice, or a line. */
function TypedField({ field, value, error, onChange }: TypedFieldProps) {
  const text = typeof value === "string" ? value : "";
  const tall = field.kind === "list" || field.kind === "json";
  return (
    <Field
      id={inputId(field.name)}
      label={field.label}
      hint={hint(field)}
      error={error}
      aside={field.required ? undefined : "optional"}
      className={cn("content-start", tall && "col-span-full")}
    >
      {(control) =>
        field.kind === "enum" ? (
          <NativeSelect {...control} value={text} onChange={(event) => onChange(event.target.value)}>
            {field.required ? null : <option value="">Server default</option>}
            {field.options.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </NativeSelect>
        ) : tall ? (
          <Textarea
            {...control}
            rows={field.kind === "json" ? 5 : 3}
            autoComplete="off"
            spellCheck={false}
            // A text area has no password type, so a secret one draws dots through CSS.
            className={cn("font-mono text-sm", field.secret && "[-webkit-text-security:disc]")}
            value={text}
            onChange={(event) => onChange(event.target.value)}
          />
        ) : (
          <Input
            {...control}
            type={field.secret ? "password" : "text"}
            inputMode={field.kind === "integer" ? "numeric" : field.kind === "number" ? "decimal" : undefined}
            autoComplete="off"
            spellCheck={false}
            className={field.kind === "string" ? "font-mono text-sm" : undefined}
            value={text}
            onChange={(event) => onChange(event.target.value)}
          />
        )
      }
    </Field>
  );
}

/**
 * The inputs of one tool, drawn from its input schema. Text, numbers, choices, on/off
 * switches and lists each get the plain control for their kind; anything the schema
 * describes in a way this form does not know becomes a JSON box, checked on submit.
 */
export function ToolFields({ fields, values, errors, onChange }: ToolFieldsProps) {
  const switches = fields.filter((field) => field.kind === "boolean");
  const typed = fields.filter((field) => field.kind !== "boolean");
  return (
    <>
      {typed.length ? (
        <div className={cn(tilesClass, "gap-4")}>
          {typed.map((field) => (
            <TypedField
              key={field.name}
              field={field}
              value={values[field.name]}
              error={errors.get(`input.${field.name}`) ?? null}
              onChange={(value) => onChange(field.name, value)}
            />
          ))}
        </div>
      ) : null}
      {switches.length ? (
        <div className={cn(tilesClass, "gap-x-4 gap-y-3")}>
          {switches.map((field) => (
            <Choice
              key={field.name}
              kind="switch"
              id={inputId(field.name)}
              label={field.label}
              hint={field.description || undefined}
              checked={values[field.name] === true}
              onChange={(event) => onChange(field.name, event.target.checked)}
            />
          ))}
        </div>
      ) : null}
    </>
  );
}
