import { useRef } from "react";

import { cn } from "@/lib/cn";
import { gsap, motionAllowed, useGSAP } from "@/lib/motion";

export interface BarSegment {
  key: string;
  label: string;
  count: number;
  /** A CSS colour for the fill. The word and the number under it carry the meaning. */
  fill: string;
}

interface DimensionBarProps {
  /** What the bar measures, for screen readers, like "Findings by severity". */
  label: string;
  /** The measurement on the dimension line, like "7 findings". */
  total: string;
  segments: readonly BarSegment[];
  /** With `onSelect` the parts are buttons; pressing the selected one again clears it. */
  selected?: string | null;
  onSelect?: (key: string | null) => void;
  className?: string;
}

function Arrow({ side }: { side: "left" | "right" }) {
  return (
    <span data-line className={cn("relative h-px flex-1 bg-ink", side === "left" ? "origin-right" : "origin-left")}>
      <svg
        width="8"
        height="7"
        viewBox="0 0 8 7"
        className={cn("absolute -top-[3px]", side === "left" ? "left-0" : "right-0 -scale-x-100")}
        focusable="false"
      >
        <path d="M0 3.5 8 0v7z" fill="var(--ink)" />
      </svg>
    </span>
  );
}

/**
 * A whole split into parts, drawn like a dimensioned length: a line with the total, then one part
 * per group, as wide as its share. The line opens and the parts grow once when the bar appears.
 */
export function DimensionBar({ label, total, segments, selected = null, onSelect, className }: DimensionBarProps) {
  const root = useRef<HTMLDivElement>(null);
  const parts = segments.filter((segment) => segment.count > 0);

  useGSAP(
    () => {
      if (!motionAllowed()) return;
      gsap
        .timeline()
        .from("[data-line]", { scaleX: 0, duration: 0.45 })
        .from("[data-fill]", { scaleX: 0, transformOrigin: "0 50%", duration: 0.5, stagger: 0.07 }, 0.12);
    },
    { scope: root },
  );

  if (!parts.length) return null;
  return (
    <div ref={root} role="group" aria-label={label} className={cn("min-w-0", className)}>
      <div className="flex h-5 items-center text-sm">
        <span aria-hidden="true" className="h-3.5 w-px bg-ink" />
        <Arrow side="left" />
        <span className="px-2.5 font-medium whitespace-nowrap">{total}</span>
        <Arrow side="right" />
        <span aria-hidden="true" className="h-3.5 w-px bg-ink" />
      </div>
      <ul className="mt-2 flex gap-0.5">
        {parts.map((segment, index) => {
          const pressed = segment.key === selected;
          const face = (
            <>
              <span
                data-fill
                aria-hidden="true"
                style={{ background: segment.fill }}
                className={cn(
                  "block h-7 rounded-[2px] transition-opacity duration-150",
                  index === 0 && "rounded-l-[6px]",
                  index === parts.length - 1 && "rounded-r-[6px]",
                  selected && !pressed && "opacity-30",
                  onSelect && "group-hover:opacity-80",
                )}
              />
              <span className={cn("block text-sm text-graphite", pressed && "text-ink underline underline-offset-[3px]", onSelect && "group-hover:text-ink")}>
                {segment.label}
              </span>
              <span className="block text-lg font-medium text-ink">{segment.count}</span>
            </>
          );
          return (
            <li key={segment.key} style={{ flexGrow: segment.count }} className="min-w-13 basis-0 md:min-w-16">
              {onSelect ? (
                <button
                  type="button"
                  aria-pressed={pressed}
                  onClick={() => onSelect(pressed ? null : segment.key)}
                  className="group grid w-full cursor-pointer gap-1 rounded-[4px] text-left"
                >
                  {face}
                </button>
              ) : (
                <div className="grid gap-1">{face}</div>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
