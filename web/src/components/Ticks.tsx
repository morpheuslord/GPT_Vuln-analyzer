/** A ruler's tick marks across its container: `count` divisions, with taller ticks at the ends and the middle. */
export function Ticks({ count, className }: { count: number; className?: string }) {
  return (
    <svg viewBox={`0 0 ${count} 1`} preserveAspectRatio="none" aria-hidden="true" focusable="false" className={className}>
      {Array.from({ length: count + 1 }, (_, i) => (
        <line key={i} x1={i} x2={i} y1={i % (count / 2) ? 0.3 : 0} y2={1} stroke="currentColor" vectorEffect="non-scaling-stroke" />
      ))}
    </svg>
  );
}
