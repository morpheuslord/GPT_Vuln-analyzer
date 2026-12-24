import { useState } from "react";

import { ReconciliationInfo } from "@/domain/reconciliation";
import { cn } from "@/lib/cn";

import { Seal } from "./Seal";
import { SealBench } from "./SealBench";

interface SealFigureProps {
  /** Findings per state, for the numbers in the legend. */
  counts: Readonly<Record<string, number>>;
  /** The state the list is filtered by, or "" for none. */
  value: string;
  /** Called with a state to filter by, or "" to clear the filter. */
  onChange: (state: string) => void;
  className?: string;
}

/**
 * Explains the seal: a drawing of one state, its meaning in a sentence, and every state with how
 * many findings are in it. Picking a state shows it and filters the list; picking a state no
 * finding is in only shows it.
 */
export function SealFigure({ counts, value, onChange, className }: SealFigureProps) {
  const [looked, setLooked] = useState<string | null>(null);
  const present = ReconciliationInfo.KNOWN.filter((state) => (counts[state] ?? 0) > 0);
  const shown = value || looked || present[0] || ReconciliationInfo.KNOWN[0]!;
  const info = ReconciliationInfo.of(shown);

  const pick = (state: string) => {
    setLooked(state);
    const next = (counts[state] ?? 0) > 0 && state !== value ? state : "";
    if (next !== value) onChange(next);
  };

  return (
    <section aria-label="What the seals mean" className={cn("overflow-hidden rounded-[var(--radius-panel)] border border-ink", className)}>
      <SealBench state={shown} className="block h-auto w-full border-b border-rule bg-sheet" />
      <div className="grid min-h-24 content-start gap-1 px-4 py-3">
        <h3 className="font-medium">{info.label}</h3>
        <p className="text-sm text-graphite">{info.description}</p>
      </div>
      <ul>
        {ReconciliationInfo.KNOWN.map((state) => {
          const count = counts[state] ?? 0;
          return (
            <li key={state} className="border-t border-rule">
              <button
                type="button"
                aria-pressed={state === shown}
                onClick={() => pick(state)}
                className={cn(
                  "grid h-9 w-full cursor-pointer grid-cols-[1.125rem_1fr_auto] items-center gap-2 px-4 text-left hover:bg-sheet focus-visible:-outline-offset-2",
                  state === shown && "bg-wash font-medium hover:bg-wash",
                )}
              >
                <span aria-hidden="true" className="inline-flex">
                  <Seal state={state} size={14} />
                </span>
                <span>{ReconciliationInfo.of(state).label}</span>
                <span className={cn(count === 0 && "font-normal text-graphite")}>{count}</span>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
