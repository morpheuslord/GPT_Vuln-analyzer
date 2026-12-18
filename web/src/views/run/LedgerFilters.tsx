import { forwardRef } from "react";

import { Input, NativeSelect } from "@/components/ui/input";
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
}

/** Narrow the list by severity, state, tool, text or "needs review". `/` jumps to the text box. */
export const LedgerFilters = forwardRef<HTMLInputElement, LedgerFiltersProps>(function LedgerFilters(
  { idPrefix, values, onChange, tools, states },
  textRef,
) {
  const set = (patch: Partial<LedgerFilterValues>) => onChange({ ...values, ...patch });
  return (
    <div role="search" aria-label="Filter findings" className="flex flex-wrap items-end gap-3 pb-3">
      <div className="grid gap-1">
        <label htmlFor={`${idPrefix}-severity`} className="text-sm text-graphite">
          Severity
        </label>
        <NativeSelect id={`${idPrefix}-severity`} className="w-32" value={values.severity} onChange={(event) => set({ severity: event.target.value })}>
          <option value="">Any</option>
          {[...SeverityScale.LEVELS].reverse().map((level) => (
            <option key={level.key} value={level.key}>
              {level.label}
            </option>
          ))}
        </NativeSelect>
      </div>
      {states.length > 1 ? (
        <div className="grid gap-1">
          <label htmlFor={`${idPrefix}-state`} className="text-sm text-graphite">
            State
          </label>
          <NativeSelect id={`${idPrefix}-state`} className="w-48" value={values.state} onChange={(event) => set({ state: event.target.value })}>
            <option value="">Any</option>
            {states.map((state) => (
              <option key={state} value={state}>
                {ReconciliationInfo.of(state).label}
              </option>
            ))}
          </NativeSelect>
        </div>
      ) : null}
      <div className="grid gap-1">
        <label htmlFor={`${idPrefix}-tool`} className="text-sm text-graphite">
          Tool
        </label>
        <NativeSelect id={`${idPrefix}-tool`} className="w-32" value={values.tool} onChange={(event) => set({ tool: event.target.value })}>
          <option value="">Any</option>
          {tools.map((tool) => (
            <option key={tool} value={tool}>
              {tool}
            </option>
          ))}
        </NativeSelect>
      </div>
      <div className="grid min-w-48 flex-1 gap-1">
        <label htmlFor={`${idPrefix}-text`} className="text-sm text-graphite">
          Filter by text <kbd className="ml-1 rounded-[3px] border border-rule px-1 font-mono text-xs">/</kbd>
        </label>
        <Input
          ref={textRef}
          id={`${idPrefix}-text`}
          type="search"
          autoComplete="off"
          spellCheck={false}
          placeholder="Title, subject, rule, CVE or fingerprint"
          value={values.text}
          onChange={(event) => set({ text: event.target.value })}
        />
      </div>
      <div className="flex h-9 items-center gap-2">
        <input
          id={`${idPrefix}-review`}
          type="checkbox"
          className="size-4 accent-[var(--pencil)]"
          checked={values.needsReview}
          onChange={(event) => set({ needsReview: event.target.checked })}
        />
        <label htmlFor={`${idPrefix}-review`} className="text-base">
          Needs review only
        </label>
      </div>
    </div>
  );
});
