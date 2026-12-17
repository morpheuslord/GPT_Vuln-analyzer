import type { Finding, ProviderView } from "@/api/contract";

import { FactChip } from "./EvidenceList";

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

interface ModelColumnProps {
  finding: Finding;
  highlighted: string | null;
  onCite: (id: string) => void;
}

/**
 * The model side, in the editor's blue pencil: one margin note per provider. Provider
 * labels are shown as the server gives them (anonymised during review). The text is the
 * model's argument, never a verdict; it cannot change the measured column next to it.
 */
export function ModelColumn({ finding, highlighted, onCite }: ModelColumnProps) {
  const views = finding.llm_views ?? [];
  return (
    <section aria-labelledby="model-heading" className="grid content-start gap-3">
      <h3 id="model-heading" className="text-md font-semibold text-pencil">
        Model
      </h3>
      {views.length === 0 ? (
        <p className="text-graphite">No model analysis for this finding.</p>
      ) : (
        views.map((view, index) => (
          <article key={`${view.label}-${index}`} aria-label={view.label || `Provider ${index + 1}`} className="grid gap-1.5 border-l-2 border-pencil pl-3">
            <p className="flex flex-wrap items-baseline gap-x-2">
              <bdi className="font-medium text-ink">{view.label || `Provider ${index + 1}`}</bdi>
              <span className="text-pencil">{stanceWord(view.stance)}</span>
              {view.blind_claimed ? <span className="text-sm text-graphite">raised it before seeing the measured result</span> : null}
            </p>
            {view.changed_from_blind ? (
              <p className="text-sm font-medium text-ink">Changed after seeing the measured result</p>
            ) : null}
            {view.possible_sycophancy ? <p className="text-sm font-medium text-ink">Possible agreement bias</p> : null}
            {view.justification ? (
              <p className="whitespace-pre-line text-pencil [overflow-wrap:anywhere]">
                <bdi>{view.justification}</bdi>
              </p>
            ) : (
              <p className="text-graphite">No justification given.</p>
            )}
            {view.cited_fact_ids?.length ? (
              <span className="flex flex-wrap gap-1.5">
                {view.cited_fact_ids.map((id) => (
                  <FactChip key={id} id={id} highlighted={highlighted === id} onActivate={onCite} />
                ))}
              </span>
            ) : null}
          </article>
        ))
      )}
    </section>
  );
}
