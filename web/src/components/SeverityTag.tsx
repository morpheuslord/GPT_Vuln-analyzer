import { SeverityScale } from "@/domain/severity";
import { cn } from "@/lib/cn";

const TEXT: Record<string, string> = {
  info: "text-sev-info",
  low: "text-sev-low",
  medium: "text-sev-medium",
  high: "text-sev-high",
  critical: "text-sev-critical",
  unknown: "text-graphite",
};

const TICK: Record<string, string> = {
  info: "bg-sev-info",
  low: "bg-sev-low",
  medium: "bg-sev-medium",
  high: "bg-sev-high",
  critical: "bg-sev-critical",
  unknown: "bg-graphite",
};

/** The severity word with a short coloured tick. The word always carries the meaning. */
export function SeverityTag({ value, className }: { value: unknown; className?: string }) {
  const level = SeverityScale.of(value);
  return (
    <span className={cn("inline-flex items-center gap-1.5 font-medium", TEXT[level.key], className)}>
      <span aria-hidden="true" className={cn("h-3 w-[3px] rounded-full", TICK[level.key])} />
      {level.label}
    </span>
  );
}
