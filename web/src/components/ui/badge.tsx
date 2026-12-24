import { cva, type VariantProps } from "class-variance-authority";
import type { ReactNode } from "react";

import { cn } from "@/lib/cn";

const badgeVariants = cva("inline-flex items-center gap-1 rounded-[4px] border px-1.5 text-xs font-medium whitespace-nowrap", {
  variants: {
    tone: {
      plain: "border-edge text-ink",
      warn: "border-st-warn text-st-warn",
      fail: "border-st-fail text-st-fail",
    },
  },
  defaultVariants: { tone: "plain" },
});

/** A short word in an outline. Colour only for a state the reader has to act on. */
export function Badge({ tone, className, children }: VariantProps<typeof badgeVariants> & { className?: string; children: ReactNode }) {
  return <span className={cn(badgeVariants({ tone }), className)}>{children}</span>;
}
