import { defaultRangeExtractor, useVirtualizer, type Range } from "@tanstack/react-virtual";
import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";

import type { Finding } from "@/api/contract";
import { Ident } from "@/components/Ident";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { cn } from "@/lib/cn";

export const ROW_HEIGHT = 52;
const COLUMNS = "grid grid-cols-[1.75rem_5.5rem_4.5rem_minmax(8rem,1fr)_minmax(10rem,2fr)_4rem] items-center gap-x-3";

interface LedgerTableProps {
  findings: readonly Finding[];
  /** Fingerprint of the finding open in the detail view, if any. */
  selected: string | null;
  onSelect: (fingerprint: string) => void;
  label: string;
}

/**
 * The dense findings list: a keyboard grid over a virtualised body, so ten thousand rows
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
    estimateSize: () => ROW_HEIGHT,
    overscan: 8,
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
    const page = Math.max(1, Math.floor((scroller.current?.clientHeight || 640) / ROW_HEIGHT) - 1);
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
    <div role="grid" aria-label={label} aria-rowcount={count + 1} aria-colcount={6} className="grid min-w-0 text-base">
      <div role="rowgroup">
        <div role="row" aria-rowindex={1} className={cn(COLUMNS, "h-9 border-b border-rule px-3 text-sm text-graphite")}>
          <span role="columnheader" aria-colindex={1}>
            <span className="sr-only">State</span>
          </span>
          <span role="columnheader" aria-colindex={2}>
            Severity
          </span>
          <span role="columnheader" aria-colindex={3}>
            Tool
          </span>
          <span role="columnheader" aria-colindex={4}>
            Subject
          </span>
          <span role="columnheader" aria-colindex={5}>
            Title
          </span>
          <span role="columnheader" aria-colindex={6}>
            Review
          </span>
        </div>
      </div>
      <div
        ref={scroller}
        role="rowgroup"
        className="relative h-[min(70vh,48rem)] overflow-y-auto overscroll-contain"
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
                style={{ height: ROW_HEIGHT, transform: `translateY(${item.start}px)` }}
                className={cn(
                  COLUMNS,
                  "absolute top-0 left-0 w-full cursor-pointer border-b border-rule px-3 transition-colors duration-100 hover:bg-pencil-wash/60 focus-visible:-outline-offset-2",
                  isSelected && "bg-pencil-wash",
                )}
              >
                <span role="gridcell" aria-colindex={1}>
                  <Seal state={finding.state} size={12} />
                </span>
                <span role="gridcell" aria-colindex={2}>
                  <SeverityTag value={finding.severity} />
                </span>
                <span role="gridcell" aria-colindex={3} className="truncate text-graphite">
                  <bdi>{finding.tool}</bdi>
                </span>
                <span role="gridcell" aria-colindex={4} className="min-w-0">
                  <Ident clamp={1}>{finding.subject}</Ident>
                </span>
                <span role="gridcell" aria-colindex={5} className="min-w-0">
                  <bdi className="line-clamp-2 [overflow-wrap:anywhere]" data-testid="row-title">
                    {finding.title}
                  </bdi>
                </span>
                <span role="gridcell" aria-colindex={6} className="text-sm">
                  {finding.needs_review ? <span className="font-medium text-sev-medium">Review</span> : null}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
