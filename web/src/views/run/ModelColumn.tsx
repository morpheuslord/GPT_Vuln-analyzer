import type { ReactNode } from "react";

import type { Finding, ProviderView } from "@/api/contract";
import { cn } from "@/lib/cn";

import { FactChip } from "./EvidenceList";
import { ModelSide } from "./TwoSides";

const STANCE_WORDS: Record<string, string> = {
  AGREE: "Agrees",
  DISPUTE: "Disputes",
  ADD: "Adds a finding",
  REFINE: "Refines",
};

export function stanceWord(stance: ProviderView["stance"] | string | null | undefined): string {
  if (stance === null || stance === undefined) return "No stance given";
  return STANCE_WORDS[stance] ?? `Unknown stance (${String(stance).slice(0, 40)})`;
}

interface ProviderArgumentProps {
  view: ProviderView;
  /** Names the provider by position when the server sends no label. */
  index: number;
  /** Cut a long argument to four lines, for a card that opens the whole finding. */
  clamp?: boolean;
  children?: ReactNode;
}

/** One provider's position and why. The text is the model's argument, never a verdict. */
export function ProviderArgument({ view, index, clamp = false, children }: ProviderArgumentProps) {
  const name = view.label || `Provider ${index + 1}`;
  return (
    <article aria-label={name} className="grid min-w-0 gap-1 not-first-of-type:border-t not-first-of-type:border-rule not-first-of-type:pt-3">
      <p className="[overflow-wrap:anywhere]">
        <bdi className="font-medium">{name}</bdi> <span>{stanceWord(view.stance)}</span>
      </p>
      {view.blind_claimed ? <p className="text-sm text-graphite">Raised it before seeing the measured result</p> : null}
      {view.changed_from_blind ? <p className="text-sm font-medium">Changed after seeing the measured result</p> : null}
      {view.possible_sycophancy ? <p className="text-sm font-medium">Possible agreement bias</p> : null}
      {view.justification ? (
        <p className={cn("whitespace-pre-line [overflow-wrap:anywhere]", clamp && "line-clamp-4")}>
          <bdi>{view.justification}</bdi>
        </p>
      ) : (
        <p className="text-graphite">No justification given.</p>
      )}
      {children}
    </article>
  );
}

interface ModelColumnProps {
  finding: Finding;
  highlighted: string | null;
  onCite: (id: string) => void;
}

/**
 * The model side: one argument per provider. Provider labels are shown as the server gives them
 * (anonymised during review). Nothing here can change the measured column next to it.
 */
export function ModelColumn({ finding, highlighted, onCite }: ModelColumnProps) {
  const views = finding.llm_views ?? [];
  return (
    <ModelSide headingId="model-heading">
      {views.length === 0 ? (
        <p className="text-graphite">No model analysis for this finding.</p>
      ) : (
        views.map((view, index) => (
          <ProviderArgument key={`${view.label}-${index}`} view={view} index={index}>
            {view.cited_fact_ids?.length ? (
              <span className="mt-1 flex flex-wrap gap-1.5">
                {view.cited_fact_ids.map((id) => (
                  <FactChip key={id} id={id} highlighted={highlighted === id} onActivate={onCite} />
                ))}
              </span>
            ) : null}
          </ProviderArgument>
        ))
      )}
    </ModelSide>
  );
}
