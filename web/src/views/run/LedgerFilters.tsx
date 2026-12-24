import { forwardRef } from "react";

import { Choice } from "@/components/ui/choice";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { Kbd } from "@/components/ui/kbd";
import type { LedgerFilter } from "@/domain/ledger";
import { ReconciliationInfo } from "@/domain/reconciliation";
import { SeverityScale } from "@/domain/severity";

export interface LedgerFilterValues {
  severity: string;
  state: string;
  tool: string;
  text: string;
  needsReview: boolean;
}

export const NO_FILTER: LedgerFilterValues = { severity: "", state: "", tool: "", text: "", needsReview: false };

// The selects share a row at any width; beside a full-width list they stop growing and the text box joins them.
const SELECT = "min-w-0 flex-1 basis-0 @min-[56rem]/filters:max-w-44";

/** The form values as a `LedgerView` filter; an empty select means "any". */
export function toLedgerFilter(values: LedgerFilterValues): LedgerFilter {
  return {
    severities: values.severity ? [values.severity] : undefined,
    states: values.state ? [values.state] : undefined,
    tools: values.tool ? [values.tool] : undefined,
    text: values.text || undefined,
    needsReview: values.needsReview || undefined,
  };
}

interface LedgerFiltersProps {
  idPrefix: string;
  values: LedgerFilterValues;
  onChange: (values: LedgerFilterValues) => void;
  tools: readonly string[];
  /** States to offer; the hypotheses list has only one, so it hides the select. */
  states: readonly string[];
  /** How much the filters left, like "3 of 7 shown". */
  result?: string | null;
}

/** Narrow the list by severity, state, tool, text or "needs review". `/` jumps to the text box. */
export const LedgerFilters = forwardRef<HTMLInputElement, LedgerFiltersProps>(function LedgerFilters(
  { idPrefix, values, onChange, tools, states, result },
  textRef,
) {
  const set = (patch: Partial<LedgerFilterValues>) => onChange({ ...values, ...patch });
  return (
    <div role="search" aria-label="Filter findings" className="@container/filters">
      <div className="flex flex-wrap gap-2.5">
        <Field id={`${idPrefix}-severity`} label="Severity" className={SELECT}>
          {(control) => (
            <NativeSelect {...control} value={values.severity} onChange={(event) => set({ severity: event.target.value })}>
              <option value="">Any</option>
              {[...SeverityScale.LEVELS].reverse().map((level) => (
                <option key={level.key} value={level.key}>
                  {level.label}
                </option>
              ))}
            </NativeSelect>
          )}
        </Field>
        {states.length > 1 ? (
          <Field id={`${idPrefix}-state`} label="State" className={SELECT}>
            {(control) => (
              <NativeSelect {...control} value={values.state} onChange={(event) => set({ state: event.target.value })}>
                <option value="">Any</option>
                {states.map((state) => (
                  <option key={state} value={state}>
                    {ReconciliationInfo.of(state).label}
                  </option>
                ))}
              </NativeSelect>
            )}
          </Field>
        ) : null}
        <Field id={`${idPrefix}-tool`} label="Tool" className={SELECT}>
          {(control) => (
            <NativeSelect {...control} value={values.tool} onChange={(event) => set({ tool: event.target.value })}>
              <option value="">Any</option>
              {tools.map((tool) => (
                <option key={tool} value={tool}>
                  {tool}
                </option>
              ))}
            </NativeSelect>
          )}
        </Field>
        <Field
          id={`${idPrefix}-text`}
          label={
            <>
              Filter by text <Kbd className="-my-1 ml-1">/</Kbd>
            </>
          }
          className="basis-full @min-[56rem]/filters:flex-1 @min-[56rem]/filters:basis-0"
        >
          {(control) => (
            <Input
              ref={textRef}
              {...control}
              type="search"
              autoComplete="off"
              spellCheck={false}
              placeholder="Title, subject, rule, CVE or fingerprint"
              value={values.text}
              onChange={(event) => set({ text: event.target.value })}
            />
          )}
        </Field>
        <div className="flex min-h-6 basis-full flex-wrap items-center justify-between gap-x-4">
          <Choice
            kind="check"
            id={`${idPrefix}-review`}
            label="Needs review only"
            checked={values.needsReview}
            onChange={(event) => set({ needsReview: event.target.checked })}
          />
          {result ? <p className="text-sm text-graphite">{result}</p> : null}
        </div>
      </div>
    </div>
  );
});
