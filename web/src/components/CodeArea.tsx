import { forwardRef, memo, useRef, type CSSProperties, type TextareaHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

interface CodeAreaProps extends Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, "value" | "defaultValue" | "wrap"> {
  value: string;
  /** 1-based lines with a problem. Their numbers stand out in the gutter. */
  badLines?: ReadonlySet<number>;
}

const NO_LINES: ReadonlySet<number> = new Set();

function countLines(text: string): number {
  let lines = 1;
  for (let at = text.indexOf("\n"); at >= 0; at = text.indexOf("\n", at + 1)) lines += 1;
  return lines;
}

/** Drawn again only when a line comes, goes or changes state, so typing in a long file stays quick. */
const Numbers = memo(function Numbers({ lines, badLines }: { lines: number; badLines: ReadonlySet<number> }) {
  return Array.from({ length: lines }, (_, index) => (
    <div key={index + 1} className={badLines.has(index + 1) ? "font-medium text-st-fail" : undefined}>
      {index + 1}
    </div>
  ));
});

/**
 * A plain textarea with line numbers beside it, for YAML someone pastes or writes here. Lines never
 * wrap, so a number always names the line a message is about. The numbers are hidden from screen
 * readers, which already say where the caret is.
 */
export const CodeArea = forwardRef<HTMLTextAreaElement, CodeAreaProps>(function CodeArea(
  { value, badLines = NO_LINES, className, onScroll, ...props },
  ref,
) {
  const gutter = useRef<HTMLDivElement>(null);
  const lines = countLines(value);
  const digits = String(lines).length;
  return (
    <div
      className={cn(
        "grid grid-cols-[max(2.75rem,calc(var(--digits)*1ch+1.25rem))_minmax(0,1fr)] overflow-hidden rounded-[var(--radius-panel)] border border-ink bg-paper font-mono text-[0.8125rem] leading-6 has-[textarea:focus-visible]:outline-2 has-[textarea:focus-visible]:outline-offset-2 has-[textarea:focus-visible]:outline-ink",
        // A marked line already says where the problem is; without one, the frame has to.
        !badLines.size && "has-[[aria-invalid=true]]:border-st-fail has-[[aria-invalid=true]]:shadow-[inset_0_0_0_1px_var(--st-fail)]",
      )}
      style={{ "--digits": digits } as CSSProperties}
    >
      {/* Its own size counts for nothing, so a long file scrolls instead of stretching the frame. The
          extra room at the end keeps it in step when the text has a sideways scrollbar. */}
      <div
        ref={gutter}
        aria-hidden="true"
        className="pointer-events-none overflow-hidden border-r border-rule bg-sheet pt-3 pr-2.5 pb-10 text-right text-graphite select-none [contain:size]"
      >
        <Numbers lines={lines} badLines={badLines} />
      </div>
      <textarea
        ref={ref}
        value={value}
        wrap="off"
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
        onScroll={(event) => {
          if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop;
          onScroll?.(event);
        }}
        className={cn("block w-full resize-y bg-transparent px-3.5 py-3 text-ink outline-none placeholder:text-graphite", className)}
        {...props}
      />
    </div>
  );
});
