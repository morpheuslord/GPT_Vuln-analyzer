import type { ReactNode } from "react";

import { SideMark } from "@/components/SideMark";
import { cn } from "@/lib/cn";

interface SideProps {
  /** With an id the side is a landmark named by its heading; leave it out where many sides share a page. */
  headingId?: string;
  children: ReactNode;
}

const SIDE = "grid min-w-0 content-start gap-3 px-4.5 pt-4 pb-4.5";
const HEADING = "flex items-center gap-2 text-md font-medium";

function Heading({ side, id }: { side: "measured" | "model"; id?: string }) {
  const words = (
    <>
      <SideMark side={side} />
      {side === "measured" ? "Measured" : "Model"}
    </>
  );
  return id ? (
    <h3 id={id} className={HEADING}>
      {words}
    </h3>
  ) : (
    <p className={HEADING}>{words}</p>
  );
}

/** What a rule measured: always the left or upper half, on white. */
export function MeasuredSide({ headingId, children }: SideProps) {
  const Tag = headingId ? "section" : "div";
  return (
    <Tag aria-labelledby={headingId} data-side="measured" className={cn(SIDE, "bg-paper")}>
      <Heading side="measured" id={headingId} />
      {children}
    </Tag>
  );
}

/** What a model argued: always the right or lower half, on grey behind a dashed line. */
export function ModelSide({ headingId, children }: SideProps) {
  const Tag = headingId ? "section" : "div";
  return (
    <Tag
      aria-labelledby={headingId}
      data-side="model"
      className={cn(SIDE, "border-t border-dashed border-ink bg-sheet @min-[34rem]/sides:border-t-0 @min-[34rem]/sides:border-l")}
    >
      <Heading side="model" id={headingId} />
      {children}
    </Tag>
  );
}

/** The measured result and the model next to each other, or stacked where two columns would be too thin to read. */
export function TwoSides({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("@container/sides overflow-hidden", className)}>
      <div className="grid @min-[34rem]/sides:grid-cols-2">{children}</div>
    </div>
  );
}
