import { CheckCircleIcon, CircleDashedIcon, CircleNotchIcon, QuestionIcon, XCircleIcon, type Icon } from "@phosphor-icons/react";

import { RunStateInfo, type RunStateKey } from "@/domain/runState";
import { cn } from "@/lib/cn";

const LOOK: Record<RunStateKey, { icon: Icon; tone: string }> = {
  queued: { icon: CircleDashedIcon, tone: "text-graphite" },
  running: { icon: CircleNotchIcon, tone: "text-st-running" },
  succeeded: { icon: CheckCircleIcon, tone: "text-st-ok" },
  failed: { icon: XCircleIcon, tone: "text-st-fail" },
  unknown: { icon: QuestionIcon, tone: "text-graphite" },
};

/** How a run is doing: an icon, a word and a colour that all say the same. */
export function RunStateTag({ state, className }: { state: unknown; className?: string }) {
  const info = RunStateInfo.of(state);
  const { icon: StateIcon, tone } = LOOK[info.key];
  return (
    <span className={cn("inline-flex items-center gap-1.5 font-medium whitespace-nowrap", tone, className)}>
      <StateIcon size={18} weight="bold" aria-hidden="true" className="shrink-0" />
      <span>{info.label}</span>
    </span>
  );
}
