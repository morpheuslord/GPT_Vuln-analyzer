import { Fragment } from "react";

import type { Finding } from "@/api/contract";
import { CONTRACT_GAPS } from "@/api/gaps";
import { Ident } from "@/components/Ident";
import { cn } from "@/lib/cn";

export interface EvidenceEntry {
  id: string;
  /** Who cites it, in order: "Finding", "Measured", then each provider's label. */
  citedBy: string[];
  /** A model cites it and the deterministic rule does not. */
  modelOnly: boolean;
}

/**
 * Every fact and evidence ID one finding cites, once each, with who cites it. IDs are
 * attacker-reachable text (they name facts parsed from target output), so they are only
 * ever shown as text and used to move focus inside the page; they never become URLs.
 */
export class EvidenceIndex {
  private constructor(readonly entries: readonly EvidenceEntry[]) {}

  static of(finding: Finding): EvidenceIndex {
    const order: string[] = [];
    const by = new Map<string, string[]>();
    const add = (id: unknown, who: string) => {
      if (typeof id !== "string" || !id) return;
      if (!by.has(id)) {
        by.set(id, []);
        order.push(id);
      }
      const list = by.get(id)!;
      if (!list.includes(who)) list.push(who);
    };
    for (const id of finding.fact_refs ?? []) add(id, "Finding");
    for (const id of finding.evidence_refs ?? []) add(id, "Finding");
    const measured = new Set(finding.det_finding?.fact_refs ?? []);
    for (const id of measured) add(id, "Measured");
    for (const view of finding.llm_views ?? []) {
      for (const id of view.cited_fact_ids ?? []) add(id, view.label || "A provider");
    }
    const modelCited = new Set((finding.llm_views ?? []).flatMap((view) => view.cited_fact_ids ?? []));
    return new EvidenceIndex(
      order.map((id) => ({ id, citedBy: by.get(id) ?? [], modelOnly: modelCited.has(id) && !measured.has(id) })),
    );
  }

  /** A DOM id for the row of `id`: any character outside [A-Za-z0-9_-] is spelled as its code point. */
  static anchor(id: string): string {
    return `ev-${Array.from(id, (char) => (/^[A-Za-z0-9_-]$/.test(char) ? char : `_${char.codePointAt(0)!.toString(16)}_`)).join("")}`;
  }
}

interface FactChipProps {
  id: string;
  highlighted: boolean;
  onActivate: (id: string) => void;
}

/** A cited fact ID. Pressing it jumps to its row in the evidence list. */
export function FactChip({ id, highlighted, onActivate }: FactChipProps) {
  return (
    <button
      type="button"
      onClick={() => onActivate(id)}
      data-highlighted={highlighted || undefined}
      aria-describedby="evidence-chip-hint"
      className={cn(
        "inline-flex min-h-6 max-w-full cursor-pointer items-center rounded-[4px] border border-edge bg-paper px-1.5 text-left hover:border-ink hover:bg-wash",
        highlighted && "border-ink bg-wash font-medium shadow-[inset_0_0_0_1px_var(--ink)]",
      )}
    >
      <Ident clamp={1}>{id}</Ident>
    </button>
  );
}

interface EvidenceListProps {
  index: EvidenceIndex;
  highlighted: string | null;
}

/** The list every chip points into. Rows take focus so a chip press lands somewhere readable. */
export function EvidenceList({ index, highlighted }: EvidenceListProps) {
  return (
    <section aria-labelledby="evidence-heading" className="grid gap-2.5">
      <h3 id="evidence-heading" className="text-md font-medium">
        Evidence cited
      </h3>
      <p id="evidence-chip-hint" className="sr-only">
        Moves to this fact in the evidence list.
      </p>
      {index.entries.length === 0 ? (
        <p className="text-graphite">This finding cites no facts.</p>
      ) : (
        <ul className="border-t border-ink">
          {index.entries.map((entry) => (
            <li
              key={entry.id}
              id={EvidenceIndex.anchor(entry.id)}
              tabIndex={-1}
              className={cn(
                "grid grid-cols-[minmax(0,7rem)_minmax(0,1fr)] items-baseline gap-3 border-b border-rule px-2 py-2 text-sm focus-visible:-outline-offset-2",
                highlighted === entry.id && "bg-wash",
              )}
            >
              <Ident>{entry.id}</Ident>
              <span className="[overflow-wrap:anywhere] text-graphite">
                Cited by{" "}
                {entry.citedBy.map((who, i) => (
                  <Fragment key={who}>
                    {i ? ", " : ""}
                    <bdi>{who}</bdi>
                  </Fragment>
                ))}
                {entry.modelOnly ? (
                  <>
                    . <span className="font-medium text-ink">Only the model cites this</span>
                  </>
                ) : null}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="text-sm text-graphite">{CONTRACT_GAPS.factValues}</p>
    </section>
  );
}
