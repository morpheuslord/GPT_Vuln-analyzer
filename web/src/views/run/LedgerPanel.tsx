import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import type { Finding } from "@/api/contract";
import { useAnnounce } from "@/app/announcer";
import { useShortcut } from "@/app/useShortcuts";
import { Note } from "@/components/Notice";
import { SealFigure } from "@/components/SealFigure";
import { SeverityBar } from "@/components/SeverityBar";
import { LedgerView } from "@/domain/ledger";
import { ReconciliationInfo } from "@/domain/reconciliation";
import { cn } from "@/lib/cn";

import { FindingDetail } from "./FindingDetail";
import { LedgerFilters, NO_FILTER, toLedgerFilter, type LedgerFilterValues } from "./LedgerFilters";
import { LedgerTable } from "./LedgerTable";
import { useListReturn } from "./useListReturn";

interface LedgerPanelProps {
  findings: readonly Finding[];
  selected: string | null;
  onSelect: (fingerprint: string | null) => void;
  /** Accessible name of the grid, like "Findings" or "Hypotheses". */
  label: string;
  /** Singular and plural of what is listed. */
  noun?: readonly [string, string];
  idPrefix: string;
  /** Explain the seals beside the list; off where every row carries the same one. */
  explainSeals?: boolean;
  intro?: ReactNode;
  empty: ReactNode;
}

/**
 * The severity bar over everything, then filters and the virtualised list, with the open finding
 * or an explanation of the seals beside it. The split follows the room this panel has, not the
 * window: where the finding would be squeezed it replaces the list, with a way back.
 * Order is the ledger's default: deterministic severity first, never model confidence.
 */
export function LedgerPanel({
  findings,
  selected,
  onSelect,
  label,
  noun = ["finding", "findings"],
  idPrefix,
  explainSeals = true,
  intro,
  empty,
}: LedgerPanelProps) {
  const [filters, setFilters] = useState<LedgerFilterValues>(NO_FILTER);
  const textBox = useRef<HTMLInputElement>(null);
  const announce = useAnnounce();
  const all = useMemo(() => new LedgerView(findings), [findings]);
  const rows = useMemo(() => all.filter(toLedgerFilter(filters)).sorted(), [all, filters]);
  const counts = useMemo(() => all.counts(), [all]);
  const states = useMemo(
    () => Object.keys(counts).sort((a, b) => ReconciliationInfo.of(a).order - ReconciliationInfo.of(b).order),
    [counts],
  );
  const finding = selected ? findings.find((item) => item.fingerprint === selected) : undefined;
  const filtered = Boolean(filters.severity || filters.state || filters.tool || filters.text.trim() || filters.needsReview);
  const [list, returnToList] = useListReturn<HTMLDivElement>(finding !== undefined);

  useShortcut("/", `Filter the ${label.toLowerCase()}`, () => textBox.current?.focus(), findings.length > 0);

  // Tell screen reader users how many rows the filters left, once typing settles.
  useEffect(() => {
    if (!filtered) return undefined;
    const timer = window.setTimeout(() => announce(`${rows.length} of ${findings.length} shown.`), 400);
    return () => window.clearTimeout(timer);
  }, [announce, filtered, findings.length, rows.length]);

  if (findings.length === 0) return <div className="pt-5.5 md:pt-7">{empty}</div>;

  return (
    <div className="@container/split grid gap-5.5 pt-5.5 md:gap-7 md:pt-7">
      {intro}
      <SeverityBar
        findings={findings}
        noun={noun}
        selected={filters.severity || null}
        onSelect={(severity) => setFilters((current) => ({ ...current, severity: severity ?? "" }))}
      />
      <div
        className={cn(
          "grid items-start gap-x-8 gap-y-7",
          finding && "@min-[56rem]/split:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]",
          !finding && explainSeals && "@min-[46rem]/split:grid-cols-[minmax(0,1fr)_330px]",
        )}
      >
        <div ref={list} className={cn("grid min-w-0 gap-4.5", finding && "hidden @min-[56rem]/split:grid")}>
          <LedgerFilters
            ref={textBox}
            idPrefix={idPrefix}
            values={filters}
            onChange={setFilters}
            tools={all.tools()}
            states={states}
            result={filtered ? `${rows.length} of ${findings.length} shown` : null}
          />
          {rows.length ? (
            <div className="grid min-w-0 gap-2.5">
              <LedgerTable findings={rows} selected={selected} onSelect={onSelect} label={label} />
              <p className="text-sm text-graphite pointer-coarse:hidden">
                Use the arrow keys or j and k to move, and Enter to open.
              </p>
            </div>
          ) : (
            <Note title="Nothing matches these filters.">Clear a filter to see more.</Note>
          )}
        </div>
        {finding ? (
          <FindingDetail
            key={finding.fingerprint}
            finding={finding}
            onBack={() => {
              returnToList((entry) => entry.role === "row" && entry.tabIndex === 0);
              onSelect(null);
            }}
          />
        ) : explainSeals ? (
          <SealFigure
            counts={counts}
            value={filters.state}
            onChange={(state) => setFilters((current) => ({ ...current, state }))}
            className="max-w-[26rem]"
          />
        ) : null}
      </div>
    </div>
  );
}
