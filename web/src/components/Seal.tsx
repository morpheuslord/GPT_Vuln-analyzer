import { useId } from "react";

import { ReconciliationInfo, type HalfMark } from "@/domain/reconciliation";
import { cn } from "@/lib/cn";

interface SealProps {
  state: unknown;
  size?: 12 | 16;
  /** Show the state's words next to the mark. Without it the mark carries an aria-label. */
  withLabel?: boolean;
  className?: string;
}

// Each half is a D-shape in a 16x16 box: left half is the measured result, right the model.
const LEFT = "M7.25 1.5 A6.5 6.5 0 0 0 7.25 14.5 Z";
const RIGHT = "M8.75 1.5 A6.5 6.5 0 0 1 8.75 14.5 Z";

function Half({ d, mark, colour, hatchId, shift }: { d: string; mark: HalfMark; colour: string; hatchId: string; shift: number }) {
  const common = { d, transform: shift ? `translate(${shift} 0)` : undefined, strokeWidth: 1.25 };
  switch (mark) {
    case "solid":
      return <path {...common} fill={colour} stroke={colour} />;
    case "hatched":
      return <path {...common} fill={`url(#${hatchId})`} stroke={colour} />;
    case "dashed":
      return <path {...common} fill="none" stroke={colour} strokeDasharray="2 1.6" />;
    case "checked":
      return (
        <g>
          <path {...common} fill="none" stroke={colour} />
          <path d="M3.4 8.2 L5 9.9 L6.6 6.4" fill="none" stroke={colour} strokeWidth={1.4} strokeLinecap="round" />
        </g>
      );
    default:
      return <path {...common} fill="none" stroke={colour} />;
  }
}

/**
 * The split seal: how the measured result and the model relate for one finding.
 * Shape carries the meaning; colour (ink for measured, pencil for model) only repeats it.
 */
export function Seal({ state, size = 16, withLabel = false, className }: SealProps) {
  const info = ReconciliationInfo.of(state);
  const hatchId = `hatch-${useId().replace(/:/g, "")}`;
  const shift = info.seal.split ? 1 : 0;
  const mark = (
    <svg
      width={size}
      height={size}
      viewBox="-1 0 18 16"
      className="shrink-0 overflow-visible"
      role={withLabel ? undefined : "img"}
      aria-label={withLabel ? undefined : info.label}
      aria-hidden={withLabel ? true : undefined}
      focusable="false"
    >
      <defs>
        <pattern id={hatchId} width="2.5" height="2.5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="2.5" stroke="var(--pencil)" strokeWidth="1.1" />
        </pattern>
      </defs>
      <Half d={LEFT} mark={info.seal.left} colour="var(--ink)" hatchId={hatchId} shift={-shift} />
      <Half d={RIGHT} mark={info.seal.right} colour="var(--pencil)" hatchId={hatchId} shift={shift} />
    </svg>
  );
  if (!withLabel) return <span className={cn("inline-flex", className)}>{mark}</span>;
  return (
    <span className={cn("inline-flex items-center gap-1.5", className)}>
      {mark}
      <span>{info.known ? info.label : `${info.label} (${info.state})`}</span>
    </span>
  );
}
