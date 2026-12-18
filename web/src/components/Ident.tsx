import type { ReactNode } from "react";

import { cn } from "@/lib/cn";

interface IdentProps {
  children: ReactNode;
  /** Clamp to this many lines; the full text stays in the DOM and in the title. */
  clamp?: 1 | 2;
  className?: string;
}

/**
 * An identifier from the target or the tools (host, IP, fact id, fingerprint, CVE).
 * Set in the mono face for l/1/I and 0/O, bidi-isolated so a hostile RTL override
 * cannot reorder the surrounding text, and always plain text, never a link.
 */
export function Ident({ children, clamp, className }: IdentProps) {
  const title = typeof children === "string" && clamp ? children.slice(0, 2000) : undefined;
  return (
    <bdi
      title={title}
      className={cn(
        "font-mono text-[0.8125rem] [overflow-wrap:anywhere]",
        clamp === 1 && "line-clamp-1",
        clamp === 2 && "line-clamp-2",
        className,
      )}
    >
      {children}
    </bdi>
  );
}
