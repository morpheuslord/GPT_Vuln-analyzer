import type { Confidence } from "@/api/contract";

function score(value: number | null | undefined): string {
  return typeof value === "number" && Number.isFinite(value) ? value.toFixed(2) : "not available";
}

/**
 * The confidence signals, each on its own row and never folded into one number: a rule's
 * confidence and a model's are different kinds of claim. The model's own figure is
 * labelled uncalibrated, because it is what the model said, not a measured rate.
 */
export function ConfidenceBlock({ confidence }: { confidence: Confidence | null | undefined }) {
  const c = confidence ?? { rule: null, llm_verbalized: null, provider_agreement: null, self_consistency: null, calibrated: null };
  const rows: [string, string][] = [
    ["Rule", score(c.rule)],
    ["Model, uncalibrated", score(c.llm_verbalized)],
    ["Provider agreement", typeof c.provider_agreement === "string" && c.provider_agreement ? c.provider_agreement : "not available"],
    ["Self-consistency", score(c.self_consistency)],
    ["Calibrated", score(c.calibrated)],
  ];
  return (
    <section aria-labelledby="confidence-heading" className="grid gap-2">
      <h3 id="confidence-heading" className="text-md font-semibold">
        Confidence
      </h3>
      <dl className="grid grid-cols-[minmax(0,12rem)_1fr] gap-x-4 gap-y-1">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-graphite">{label}</dt>
            <dd className="tabular-nums">
              <bdi>{value}</bdi>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
