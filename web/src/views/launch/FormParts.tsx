import { useId, type ReactNode } from "react";

import { cn } from "@/lib/cn";

import type { LaunchForm, LaunchValues } from "./LaunchForm";

/** What every part of the launch form is given: the form, a way to change it, and its errors by field. */
export interface PartProps {
  form: LaunchForm;
  update: (changes: Partial<LaunchValues>) => void;
  errors: ReadonlyMap<string, string>;
}

/** Side by side while each has room, one under the other when not. */
export const tilesClass = "grid grid-cols-[repeat(auto-fit,minmax(min(100%,11.25rem),1fr))] gap-2.5";

interface SectionProps {
  title: string;
  /** Gets the heading's id, so a group of choices that the heading names can point at it. */
  children: (headingId: string) => ReactNode;
}

/** One part of the form: its heading in a narrow column, its fields beside it, a hairline above. */
export function Section({ title, children }: SectionProps) {
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      className="grid gap-x-7 gap-y-3 border-t border-rule py-6 first:border-ink @min-[34rem]/fields:grid-cols-[9.375rem_minmax(0,1fr)] @min-[34rem]/fields:gap-y-3.5"
    >
      <h2 id={id} className="text-lg font-medium">
        {title}
      </h2>
      <div className="grid min-w-0 content-start gap-4">{children(id)}</div>
    </section>
  );
}

/** The message under a control or group that `Field` cannot wrap, in the same words and colour. */
export function FieldError({ id, children }: { id: string; children: ReactNode }) {
  return (
    <p id={id} className="text-sm text-st-fail">
      <span className="font-semibold">Fix this: </span>
      {children}
    </p>
  );
}

interface ChoiceGroupProps {
  /** Where focus goes when the whole group is the problem. */
  id?: string;
  /** Named by its own legend, or by a heading that is already on the page. */
  legend?: string;
  labelledBy?: string;
  error?: string;
  errorId?: string;
  className?: string;
  children: ReactNode;
}

/** Controls that answer one question together, with one name and one error. */
export function ChoiceGroup({ id, legend, labelledBy, error, errorId, className, children }: ChoiceGroupProps) {
  const shownError = error && errorId ? errorId : undefined;
  return (
    <fieldset
      id={id}
      tabIndex={id ? -1 : undefined}
      aria-labelledby={labelledBy}
      aria-describedby={shownError}
      className="grid min-w-0 gap-1.5 focus-visible:outline-none"
    >
      {legend ? <legend className="mb-1.5 text-sm font-medium">{legend}</legend> : null}
      <div className={cn("min-w-0", className ?? tilesClass)}>{children}</div>
      {shownError ? <FieldError id={shownError}>{error}</FieldError> : null}
    </fieldset>
  );
}
