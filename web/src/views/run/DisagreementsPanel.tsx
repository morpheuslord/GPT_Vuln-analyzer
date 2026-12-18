import { useMemo } from "react";

import type { Finding } from "@/api/contract";
import { Note } from "@/components/Notice";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { Ident } from "@/components/Ident";
import { LedgerView, REASON_TEXT } from "@/domain/ledger";
import { cn } from "@/lib/cn";

import { FindingDetail } from "./FindingDetail";
import { stanceWord } from "./ModelColumn";

export const CONFLICT_NOTE = "Needs review. Does not fail the build unless fail_on_conflict is set.";

interface DisagreementsPanelProps {
  findings: readonly Finding[];
  selected: string | null;
  onSelect: (fingerprint: string | null) => void;
}

/** The providers whose view differs from a plain "agrees": they dispute, changed their mind, or may be echoing. */
function dissenters(finding: Finding) {
  return (finding.llm_views ?? []).filter(
    (view) => view.stance === "DISPUTE" || view.changed_from_blind || view.possible_sycophancy,
  );
}

/**
 * Where the measured result and a model part ways, side by side: what the rule found,
 * and what each dissenting provider argued. It compares two positions, it does not merge
 * them; the measured result stands either way.
 */
export function DisagreementsPanel({ findings, selected, onSelect }: DisagreementsPanelProps) {
  const rows = useMemo(() => new LedgerView(findings).disagreements(), [findings]);
  const finding = selected ? rows.find((item) => item.fingerprint === selected) : undefined;

  if (rows.length === 0) {
    return (
      <div className="pt-5">
        <Note title="No disagreements.">The measured results and the models agree on every finding of this run.</Note>
      </div>
    );
  }

  return (
    <div className="grid gap-x-8 gap-y-6 pt-5 lg:grid-cols-[minmax(28rem,1fr)_minmax(0,1.25fr)]">
      <ol aria-label="Disagreements" className={cn("grid content-start gap-0 border-t border-rule", finding && "hidden lg:grid")}>
        {rows.map((item) => {
          const reasons = LedgerView.reasons(item);
          const isSelected = item.fingerprint === selected;
          return (
            <li key={item.fingerprint} className={cn("grid gap-3 border-b border-rule px-3 py-4", isSelected && "bg-pencil-wash")}>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <Seal state={item.state} size={12} />
                <SeverityTag value={item.severity} />
                <Ident clamp={1} className="text-graphite">
                  {item.subject}
                </Ident>
              </div>
              <button
                type="button"
                onClick={() => onSelect(item.fingerprint)}
                aria-current={isSelected ? "true" : undefined}
                className="justify-self-start text-left font-medium text-ink underline decoration-rule underline-offset-[3px] hover:decoration-ink"
              >
                <bdi className="line-clamp-2 [overflow-wrap:anywhere]">{item.title}</bdi>
              </button>
              <ul className="grid gap-0.5 text-sm" aria-label="Why this is listed">
                {reasons.map((reason) => (
                  <li key={reason} data-reason={reason}>
                    {REASON_TEXT[reason]}
                  </li>
                ))}
              </ul>
              {item.state === "CONFLICT" ? <p className="text-sm font-medium text-sev-medium">{CONFLICT_NOTE}</p> : null}
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid content-start gap-1">
                  <p className="text-sm text-graphite">Measured</p>
                  {item.det_finding ? (
                    <p>
                      <bdi>{item.det_finding.title}</bdi>{" "}
                      <span className="text-sm">
                        (<SeverityTag value={item.det_finding.severity} />)
                      </span>
                    </p>
                  ) : (
                    <p className="text-graphite">No deterministic rule raised this.</p>
                  )}
                </div>
                <div className="grid content-start gap-2">
                  <p className="text-sm text-pencil">Model</p>
                  {dissenters(item).length ? (
                    dissenters(item).map((view, index) => (
                      <div key={`${view.label}-${index}`} className="border-l-2 border-pencil pl-2.5">
                        <p className="text-sm">
                          <bdi className="font-medium">{view.label || `Provider ${index + 1}`}</bdi>{" "}
                          <span className="text-pencil">{stanceWord(view.stance)}</span>
                        </p>
                        {view.justification ? (
                          <p className="line-clamp-4 text-pencil [overflow-wrap:anywhere]">
                            <bdi>{view.justification}</bdi>
                          </p>
                        ) : null}
                      </div>
                    ))
                  ) : (
                    <p className="text-graphite">No provider view beyond the state above.</p>
                  )}
                </div>
              </div>
            </li>
          );
        })}
      </ol>
      <div className="min-w-0">
        {finding ? (
          <FindingDetail key={finding.fingerprint} finding={finding} onBack={() => onSelect(null)} />
        ) : (
          <Note className="hidden lg:block" title="Pick a disagreement to read the whole finding." />
        )}
      </div>
    </div>
  );
}
