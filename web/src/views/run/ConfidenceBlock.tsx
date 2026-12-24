import type { Confidence } from "@/api/contract";
import { Ticks } from "@/components/Ticks";
import { cn } from "@/lib/cn";

/** Whose number it is, which decides how its needle is drawn. */
type Side = "measured" | "model";

/** One number on its own ruler from 0 to 1: a solid needle for the rule's, an outlined one for a model's. */
function Score({ value, side }: { value: number | null | undefined; side: Side }) {
  const known = typeof value === "number" && Number.isFinite(value);
  return (
    <>
      <span aria-hidden="true" className={cn("relative h-3.5 border-b border-edge", !known && "opacity-35")}>
        <Ticks count={10} className="absolute bottom-0 left-0 h-1.5 w-full overflow-visible text-edge" />
        {known ? (
          <span
            data-needle={side}
            style={{ left: `${Math.min(1, Math.max(0, value)) * 100}%` }}
            className={cn("absolute bottom-0 h-3.5 -translate-x-1/2", side === "measured" ? "w-[3px] bg-ink" : "w-[7px] border-[1.5px] border-ink bg-paper")}
          />
        ) : null}
      </span>
      <span className={known ? undefined : "text-graphite"}>{known ? value.toFixed(2) : "not available"}</span>
    </>
  );
}

/**
 * The confidence signals, each on its own ruler and never folded into one number: a rule's
 * confidence and a model's are different kinds of claim. The model's own figure is
 * labelled uncalibrated, because it is what the model said, not a measured rate.
 * Provider agreement is a count of providers, not a score, so it gets no ruler.
 */
export function ConfidenceBlock({ confidence }: { confidence: Confidence | null | undefined }) {
  const c = confidence ?? { rule: null, llm_verbalized: null, provider_agreement: null, self_consistency: null, calibrated: null };
  const agreement = typeof c.provider_agreement === "string" && c.provider_agreement ? c.provider_agreement : null;
  const rows = [
    { label: "Rule", value: <Score value={c.rule} side="measured" /> },
    { label: "Model, uncalibrated", value: <Score value={c.llm_verbalized} side="model" /> },
    {
      label: "Provider agreement",
      value: <bdi className={cn("col-start-2 [overflow-wrap:anywhere]", !agreement && "text-graphite")}>{agreement ?? "not available"}</bdi>,
    },
    { label: "Self-consistency", value: <Score value={c.self_consistency} side="model" /> },
    { label: "Calibrated", value: <Score value={c.calibrated} side="model" /> },
  ];
  return (
    <section aria-labelledby="confidence-heading" className="grid gap-3">
      <h3 id="confidence-heading" className="text-md font-medium">
        Confidence
      </h3>
      <dl className="grid gap-1.5">
        {rows.map((row) => (
          <div key={row.label} className="grid grid-cols-[8.25rem_minmax(0,1fr)] items-center gap-3.5 sm:grid-cols-[9.375rem_minmax(0,1fr)]">
            <dt className="text-graphite">{row.label}</dt>
            <dd className="grid min-w-0 grid-cols-[minmax(0,1fr)_5.75rem] items-center gap-3.5">{row.value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
