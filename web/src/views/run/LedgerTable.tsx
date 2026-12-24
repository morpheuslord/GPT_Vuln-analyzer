import { defaultRangeExtractor, observeElementRect, useVirtualizer, type Range, type Virtualizer } from "@tanstack/react-virtual";
import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";

import type { Finding } from "@/api/contract";
import { useDensity, type Density } from "@/app/preferences";
import { Ident } from "@/components/Ident";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/cn";

/** Row heights in px: comfortable fits a title of two lines over the tool and subject, compact fits one. */
export const ROW_HEIGHT: Record<Density, number> = { comfortable: 72, compact: 52 };

// Two lines per finding. The cells keep the order of the column headers and are only placed here:
// seal, severity, title and review on the first line, tool and subject under the title.
const ROW =
  "grid grid-cols-[1.125rem_4.125rem_fit-content(8rem)_minmax(0,1fr)_auto] content-center items-start gap-x-2 gap-y-0.5 pr-2 pl-1.5 leading-5 sm:grid-cols-[1.125rem_4.875rem_fit-content(12rem)_minmax(0,1fr)_auto] sm:gap-x-2.5";

const COLUMNS = ["State", "Severity", "Tool", "Subject", "Title", "Review"] as const;

/**
 * Measure the scroller, but not while the open finding hides it: a height of zero would drop every
 * row, and going back to the list would find no row to put the focus on.
 */
function observeVisibleRect(instance: Virtualizer<HTMLDivElement, Element>, report: (rect: { width: number; height: number }) => void) {
  return observeElementRect(instance, (rect) => {
    if (rect.height > 0) report(rect);
  });
}

interface LedgerTableProps {
  findings: readonly Finding[];
  /** Fingerprint of the finding open in the detail view, if any. */
  selected: string | null;
  onSelect: (fingerprint: string) => void;
  label: string;
}

/**
 * The findings list: a keyboard grid over a virtualised body, so ten thousand rows
 * cost what thirty do. One row holds focus at a time (roving tabindex); j/k or the arrows
 * move it, Home/End jump, Enter opens the detail. The focused row is always rendered,
 * even when it is scrolled away, so focus never falls back to the page.
 *
 * Every cell is text from the server, set as text and bidi-isolated; nothing becomes a link.
 */
export function LedgerTable({ findings, selected, onSelect, label }: LedgerTableProps) {
  const scroller = useRef<HTMLDivElement>(null);
  const [active, setActive] = useState(() => Math.max(0, findings.findIndex((finding) => finding.fingerprint === selected)));
  const moveFocus = useRef(false);
  const density = useDensity();
  const rowHeight = ROW_HEIGHT[density];
  const count = findings.length;
  const current = Math.min(active, Math.max(0, count - 1));

  // Keep the active row in the rendered range wherever the list is scrolled.
  const rangeExtractor = useCallback(
    (range: Range) => {
      const indexes = defaultRangeExtractor(range);
      if (current < range.count && !indexes.includes(current)) {
        indexes.push(current);
        indexes.sort((a, b) => a - b);
      }
      return indexes;
    },
    [current],
  );

  const virtualizer = useVirtualizer({
    count,
    getScrollElement: () => scroller.current,
    estimateSize: () => rowHeight,
    overscan: 8,
    observeElementRect: observeVisibleRect,
    initialRect: { width: 960, height: 640 },
    rangeExtractor,
  });

  useEffect(() => {
    if (!moveFocus.current) return;
    moveFocus.current = false;
    virtualizer.scrollToIndex(current, { align: "auto" });
    scroller.current?.querySelector<HTMLElement>(`[data-index="${current}"]`)?.focus({ preventScroll: true });
  }, [current, virtualizer]);

  const go = (index: number) => {
    moveFocus.current = true;
    setActive(Math.max(0, Math.min(count - 1, index)));
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey || !count) return;
    const page = Math.max(1, Math.floor((scroller.current?.clientHeight || 640) / rowHeight) - 1);
    switch (event.key) {
      case "ArrowDown":
      case "j":
        go(current + 1);
        break;
      case "ArrowUp":
      case "k":
        go(current - 1);
        break;
      case "PageDown":
        go(current + page);
        break;
      case "PageUp":
        go(current - page);
        break;
      case "Home":
        go(0);
        break;
      case "End":
        go(count - 1);
        break;
      case "Enter":
      case " ": {
        const finding = findings[current];
        if (finding) onSelect(finding.fingerprint);
        break;
      }
      default:
        return;
    }
    event.preventDefault();
    event.stopPropagation();
  };

  return (
    <div role="grid" aria-label={label} aria-rowcount={count + 1} aria-colcount={6} className="relative min-w-0 border-t border-ink">
      <div role="rowgroup" className="sr-only">
        <div role="row" aria-rowindex={1}>
          {COLUMNS.map((column, index) => (
            <span key={column} role="columnheader" aria-colindex={index + 1}>
              {column}
            </span>
          ))}
        </div>
      </div>
      <div
        ref={scroller}
        role="rowgroup"
        className="relative max-h-[min(70vh,48rem)] overflow-y-auto overscroll-contain"
        data-testid="ledger-scroller"
      >
        <div role="presentation" style={{ height: virtualizer.getTotalSize() }} className="relative w-full">
          {virtualizer.getVirtualItems().map((item) => {
            const finding = findings[item.index];
            if (!finding) return null;
            const isSelected = finding.fingerprint === selected;
            return (
              <div
                key={finding.fingerprint}
                role="row"
                aria-rowindex={item.index + 2}
                aria-selected={isSelected}
                tabIndex={item.index === current ? 0 : -1}
                data-index={item.index}
                onKeyDown={onKeyDown}
                onClick={() => {
                  setActive(item.index);
                  onSelect(finding.fingerprint);
                }}
                onFocus={() => {
                  if (item.index !== current) setActive(item.index);
                }}
                style={{ height: rowHeight, transform: `translateY(${item.start}px)` }}
                className={cn(
                  ROW,
                  "absolute top-0 left-0 w-full cursor-pointer border-b border-rule transition-colors duration-100 hover:bg-sheet focus-visible:-outline-offset-2",
                  isSelected && "bg-wash shadow-[inset_3px_0_0_var(--ink)] hover:bg-wash",
                )}
              >
                <span role="gridcell" aria-colindex={1} className="flex h-5 items-center">
                  <Seal state={finding.state} size={14} />
                </span>
                <span role="gridcell" aria-colindex={2}>
                  <SeverityTag value={finding.severity} />
                </span>
                <span role="gridcell" aria-colindex={3} className="col-start-3 row-start-2 truncate text-sm/4.5 text-graphite">
                  <bdi>{finding.tool}</bdi>
                </span>
                <span role="gridcell" aria-colindex={4} className="col-span-2 col-start-4 row-start-2 min-w-0 leading-4.5 text-graphite">
                  <Ident clamp={1}>{finding.subject}</Ident>
                </span>
                <span role="gridcell" aria-colindex={5} className="col-span-2 col-start-3 row-start-1 min-w-0">
                  <bdi
                    className={cn("line-clamp-2 [overflow-wrap:anywhere]", density === "compact" && "line-clamp-1 break-all")}
                    data-testid="row-title"
                  >
                    {finding.title}
                  </bdi>
                </span>
                <span role="gridcell" aria-colindex={6} className="col-start-5 row-start-1">
                  {finding.needs_review ? <Badge tone="warn">Review</Badge> : null}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
