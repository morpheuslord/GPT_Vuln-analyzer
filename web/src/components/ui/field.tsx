import { useId, type ReactNode } from "react";

import { cn } from "@/lib/cn";

export interface FieldControlProps {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
}

interface FieldProps {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | null;
  /** Shown after the label in quieter text, like "optional". */
  aside?: ReactNode;
  className?: string;
  /** A fixed id for the control, so a form can move focus to it after a failed submit. */
  id?: string;
  children: (control: FieldControlProps) => ReactNode;
}

/**
 * Label, hint and error wired to one control. The error is linked with
 * aria-describedby and marked with a word, not only a colour.
 */
export function Field({ label, hint, error, aside, className, id: fixedId, children }: FieldProps) {
  const generated = useId();
  const id = fixedId ?? generated;
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;
  return (
    <div className={cn("grid gap-1.5", className)}>
      <label htmlFor={id} className="text-sm font-medium text-ink">
        {label}
        {aside ? <span className="ml-1.5 font-normal text-graphite">{aside}</span> : null}
      </label>
      {children({ id, "aria-describedby": describedBy, "aria-invalid": error ? true : undefined })}
      {error ? (
        <p id={errorId} className="text-sm text-sev-critical">
          <span className="font-semibold">Fix this: </span>
          {error}
        </p>
      ) : null}
      {hint ? (
        <p id={hintId} className="text-sm text-graphite">
          {hint}
        </p>
      ) : null}
    </div>
  );
}
