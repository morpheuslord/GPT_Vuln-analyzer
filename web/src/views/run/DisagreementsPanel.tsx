import { useMemo } from "react";

import type { Finding } from "@/api/contract";
import { Note } from "@/components/Notice";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { Ident } from "@/components/Ident";
import { rowLinkClass } from "@/components/ui/link";
import { LedgerView, REASON_TEXT } from "@/domain/ledger";
import { cn } from "@/lib/cn";

import { FindingDetail } from "./FindingDetail";
import { ProviderArgument } from "./ModelColumn";
import { MeasuredSide, ModelSide, TwoSides } from "./TwoSides";
import { useListReturn } from "./useListReturn";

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

interface DisagreementCardProps {
  finding: Finding;
  isSelected: boolean;
  onSelect: (fingerprint: string) => void;
}

/** One disagreement: what it is about and why it is listed, then both positions next to each other. */
function DisagreementCard({ finding, isSelected, onSelect }: DisagreementCardProps) {
  const views = dissenters(finding);
  return (
    <li className="overflow-hidden rounded-[var(--radius-panel)] border border-ink">
      <div className={cn("grid gap-1.5 px-4.5 py-3.5", isSelected && "bg-wash")}>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <Seal state={finding.state} withLabel />
          <SeverityTag value={finding.severity} />
          <Ident clamp={1} className="text-graphite">
            {finding.subject}
          </Ident>
        </div>
        <button
          type="button"
          data-fingerprint={finding.fingerprint}
          onClick={() => onSelect(finding.fingerprint)}
          aria-current={isSelected ? "true" : undefined}
          className={cn(rowLinkClass, "cursor-pointer justify-self-start text-left text-md font-medium")}
        >
          <bdi className="line-clamp-2 [overflow-wrap:anywhere]">{finding.title}</bdi>
        </button>
        <ul className="grid gap-0.5 text-sm text-graphite" aria-label="Why this is listed">
          {LedgerView.reasons(finding).map((reason) => (
            <li key={reason} data-reason={reason}>
              {REASON_TEXT[reason]}
            </li>
          ))}
        </ul>
        {finding.state === "CONFLICT" ? <p className="text-sm font-medium text-st-warn">{CONFLICT_NOTE}</p> : null}
      </div>
      <TwoSides className="border-t border-ink">
        <MeasuredSide>
          {finding.det_finding ? (
            <>
              <p className="[overflow-wrap:anywhere]">
                <bdi>{finding.det_finding.title}</bdi>
              </p>
              <SeverityTag value={finding.det_finding.severity} className="justify-self-start" />
            </>
          ) : (
            <p className="text-graphite">No deterministic rule raised this.</p>
          )}
        </MeasuredSide>
        <ModelSide>
          {views.length ? (
            views.map((view, index) => <ProviderArgument key={`${view.label}-${index}`} view={view} index={index} clamp />)
          ) : (
            <p className="text-graphite">No provider view beyond the state above.</p>
          )}
        </ModelSide>
      </TwoSides>
    </li>
  );
}

/**
 * Where the measured result and a model part ways, side by side: what the rule found,
 * and what each dissenting provider argued. It compares two positions, it does not merge
 * them; the measured result stands either way. The cards use the full width until one is
 * opened; then the finding sits beside them, or takes their place where there is no room.
 */
export function DisagreementsPanel({ findings, selected, onSelect }: DisagreementsPanelProps) {
  const rows = useMemo(() => new LedgerView(findings).disagreements(), [findings]);
  const finding = selected ? rows.find((item) => item.fingerprint === selected) : undefined;
  const [list, returnToList] = useListReturn<HTMLOListElement>(finding !== undefined);

  if (rows.length === 0) {
    return (
      <div className="pt-5.5 md:pt-7">
        <Note title="No disagreements.">The measured results and the models agree on every finding of this run.</Note>
      </div>
    );
  }

  return (
    <div className="@container/split pt-5.5 md:pt-7">
      <div className={cn("grid items-start gap-x-8 gap-y-4", finding && "@min-[56rem]/split:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]")}>
        {finding ? null : <p className="text-graphite">Pick a disagreement to read the whole finding.</p>}
        <ol ref={list} aria-label="Disagreements" className={cn("grid min-w-0 gap-5", finding && "hidden @min-[56rem]/split:grid")}>
          {rows.map((item) => (
            <DisagreementCard key={item.fingerprint} finding={item} isSelected={item === finding} onSelect={onSelect} />
          ))}
        </ol>
        {finding ? (
          <FindingDetail
            key={finding.fingerprint}
            finding={finding}
            onBack={() => {
              returnToList((entry) => entry.dataset.fingerprint === finding.fingerprint);
              onSelect(null);
            }}
          />
        ) : null}
      </div>
    </div>
  );
}
