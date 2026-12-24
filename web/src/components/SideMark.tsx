/**
 * Half a seal, to head everything that belongs to one side: a solid left half for the measured
 * result, an outlined right half for the model. Decorative; the word beside it says the same.
 */
export function SideMark({ side, size = 13 }: { side: "measured" | "model"; size?: number }) {
  const measured = side === "measured";
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" focusable="false" className="shrink-0">
      <path
        d={measured ? "M10.5 1.5A6.5 6.5 0 0 0 10.5 14.5Z" : "M5.5 1.5A6.5 6.5 0 0 1 5.5 14.5Z"}
        fill={measured ? "var(--ink)" : "none"}
        stroke="var(--ink)"
        strokeWidth="1.5"
      />
    </svg>
  );
}
