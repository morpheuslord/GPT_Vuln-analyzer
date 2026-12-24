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

/** The severity word with a short tick in the same colour. The word always carries the meaning. */
export function SeverityTag({ value, className }: { value: unknown; className?: string }) {
  const level = SeverityScale.of(value);
  return (
    <span className={cn("inline-flex items-center gap-1.5 font-medium", TEXT[level.key], className)}>
      <span aria-hidden="true" className="h-3.5 w-1 rounded-[1px] bg-current" />
      {level.label}
    </span>
  );
}
