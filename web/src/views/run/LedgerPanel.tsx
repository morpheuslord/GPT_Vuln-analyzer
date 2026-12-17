import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import type { Finding } from "@/api/contract";
import { useAnnounce } from "@/app/announcer";
import { useShortcut } from "@/app/useShortcuts";
import { Note } from "@/components/Notice";
import { LedgerView } from "@/domain/ledger";
import { ReconciliationInfo } from "@/domain/reconciliation";
import { cn } from "@/lib/cn";

import { FindingDetail } from "./FindingDetail";
import { LedgerFilters, NO_FILTER, toLedgerFilter, type LedgerFilterValues } from "./LedgerFilters";
import { LedgerTable } from "./LedgerTable";

interface LedgerPanelProps {
  findings: readonly Finding[];
  selected: string | null;
  onSelect: (fingerprint: string | null) => void;
  /** Accessible name of the grid, like "Findings" or "Hypotheses". */
  label: string;
  idPrefix: string;
  intro?: ReactNode;
  empty: ReactNode;
}

/**
 * Filters, the virtualised list and the detail of the selected finding. On wide screens
 * the detail sits to the right; below 1024px it replaces the list, with a way back.
 * Order is the ledger's default: deterministic severity first, never model confidence.
 */
export function LedgerPanel({ findings, selected, onSelect, label, idPrefix, intro, empty }: LedgerPanelProps) {
  const [filters, setFilters] = useState<LedgerFilterValues>(NO_FILTER);
  const textBox = useRef<HTMLInputElement>(null);
  const announce = useAnnounce();
  const all = useMemo(() => new LedgerView(findings), [findings]);
  const rows = useMemo(() => all.filter(toLedgerFilter(filters)).sorted(), [all, filters]);
  const states = useMemo(
    () => Object.keys(all.counts()).sort((a, b) => ReconciliationInfo.of(a).order - ReconciliationInfo.of(b).order),
    [all],
  );
  const finding = selected ? findings.find((item) => item.fingerprint === selected) : undefined;
  const filtered = Boolean(filters.severity || filters.state || filters.tool || filters.text.trim() || filters.needsReview);

  useShortcut("/", `Filter the ${label.toLowerCase()}`, () => textBox.current?.focus(), findings.length > 0);

  // Tell screen reader users how many rows the filters left, once typing settles.
  useEffect(() => {
    if (!filtered) return undefined;
    const timer = window.setTimeout(() => announce(`${rows.length} of ${findings.length} shown.`), 400);
    return () => window.clearTimeout(timer);
  }, [announce, filtered, findings.length, rows.length]);

  if (findings.length === 0) return <div className="pt-5">{empty}</div>;

  return (
    <div className="grid gap-4 pt-5">
      {intro}
      <div className="grid gap-x-8 gap-y-6 lg:grid-cols-[minmax(28rem,1fr)_minmax(0,1.25fr)]">
        <div className={cn("min-w-0", finding && "hidden lg:block")}>
          <LedgerFilters
            ref={textBox}
            idPrefix={idPrefix}
            values={filters}
            onChange={setFilters}
            tools={all.tools()}
            states={states}
          />
          <p className="pb-2 text-sm text-graphite">
            {filtered ? `${rows.length} of ${findings.length} shown` : `${findings.length} ${findings.length === 1 ? "finding" : "findings"}`}
          </p>
          {rows.length ? (
            <LedgerTable findings={rows} selected={selected} onSelect={onSelect} label={label} />
          ) : (
            <Note title="Nothing matches these filters.">Clear a filter to see more.</Note>
          )}
        </div>
        <div className="min-w-0">
          {finding ? (
            <FindingDetail key={finding.fingerprint} finding={finding} onBack={() => onSelect(null)} />
          ) : (
            <Note className="hidden lg:block" title="Pick a finding to read it.">
              Use the arrow keys or j and k to move, and Enter to open.
            </Note>
          )}
        </div>
      </div>
    </div>
  );
}
