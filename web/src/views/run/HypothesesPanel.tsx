import type { Finding } from "@/api/contract";
import { Note } from "@/components/Notice";

import { LedgerPanel } from "./LedgerPanel";

export const HYPOTHESES_NOTE = "Model claims no deterministic check confirmed. They never fail a build.";

interface HypothesesPanelProps {
  hypotheses: readonly Finding[];
  selected: string | null;
  onSelect: (fingerprint: string | null) => void;
}

/** Model-only claims nothing verified. Kept apart from the ledger so they are never mistaken for findings. */
export function HypothesesPanel({ hypotheses, selected, onSelect }: HypothesesPanelProps) {
  return (
    <LedgerPanel
      findings={hypotheses}
      selected={selected}
      onSelect={onSelect}
      label="Hypotheses"
      noun={["hypothesis", "hypotheses"]}
      idPrefix="hypotheses"
      explainSeals={false}
      intro={<p className="max-w-[72ch] text-graphite">{HYPOTHESES_NOTE}</p>}
      empty={<Note title="No hypotheses.">{HYPOTHESES_NOTE}</Note>}
    />
  );
}
