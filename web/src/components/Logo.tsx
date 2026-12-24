/** The mark: a seal whose left half is measured (solid) and right half is the model's (outline). */
export function Logo({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false" className="shrink-0">
      <g stroke="var(--ink)" strokeWidth="5" strokeLinejoin="round">
        <path d="M29 8a24 24 0 0 0 0 48z" fill="var(--ink)" />
        <path d="M37 8a24 24 0 0 1 0 48z" fill="none" />
      </g>
    </svg>
  );
}
