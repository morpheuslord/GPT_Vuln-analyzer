import type { ReactNode } from "react";

import { cn } from "@/lib/cn";

export interface TitleBlockCell {
  label: string;
  value: ReactNode;
}

interface TitleBlockProps {
  cells: readonly TitleBlockCell[];
  /** "lg" for a page's headline figures, "md" for facts about one thing. */
  size?: "md" | "lg";
  /** Inside another ink frame: only hairlines above and below, no frame of its own. */
  nested?: boolean;
  className?: string;
  "aria-label"?: string;
}

/** The facts about one thing in a single frame, like the title block in the corner of a drawing. */
export function TitleBlock({ cells, size = "md", nested, className, ...props }: TitleBlockProps) {
  return (
    <dl className={cn("title-block", nested && "rounded-none border-x-0 border-rule", className)} {...props}>
      {cells.map((cell, index) => (
        // Some labels come from the server and may repeat.
        <div key={`${cell.label}-${index}`}>
          <dt className="text-sm text-graphite">{cell.label}</dt>
          <dd className={cn("font-medium [overflow-wrap:anywhere]", size === "lg" ? "text-lg md:text-xl" : "text-md")}>{cell.value}</dd>
        </div>
      ))}
    </dl>
  );
}
