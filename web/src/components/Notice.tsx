import { WarningIcon, XCircleIcon } from "@phosphor-icons/react";
import type { ReactNode } from "react";

import { ApiError } from "@/api/errors";
import { cn } from "@/lib/cn";

import { linkClass } from "./ui/link";

const FRAME = "grid justify-items-start gap-1 rounded-[var(--radius-panel)] border bg-sheet px-4.5 py-4";

interface NoteProps {
  title?: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  /** "warn" for something the reader should act on; it adds an icon and a coloured edge. */
  tone?: "plain" | "warn";
  className?: string;
}

/** A quiet block of text that explains a situation: empty lists, gaps in the API, notes. */
export function Note({ title, children, action, tone = "plain", className }: NoteProps) {
  return (
    <div className={cn(FRAME, tone === "warn" ? "border-st-warn" : "border-rule", className)}>
      {title ? (
        // Not a paragraph, so a caller can pass a heading.
        <div className="flex items-start gap-2 font-medium text-ink">
          {tone === "warn" ? <WarningIcon size={18} weight="bold" aria-hidden="true" className="mt-0.5 shrink-0 text-st-warn" /> : null}
          <div className="min-w-0">{title}</div>
        </div>
      ) : null}
      {children ? <div className="max-w-[72ch] min-w-0 text-graphite">{children}</div> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

/** Says what went wrong and what to do next. Never apologises, never vague. */
export function ErrorNote({ error, action, className }: { error: unknown; action?: ReactNode; className?: string }) {
  const detail =
    error instanceof ApiError ? error.detail : error instanceof Error ? error.message : "Something failed without a message.";
  const next =
    error instanceof ApiError && error.isAuth() ? (
      <>
        This server needs an API token. Add it in <a className={linkClass} href="#/settings">Settings</a>.
      </>
    ) : null;
  return (
    <div role="alert" className={cn(FRAME, "border-st-fail", className)}>
      <p className="flex items-start gap-2 font-medium text-ink">
        <XCircleIcon size={18} weight="bold" aria-hidden="true" className="mt-0.5 shrink-0 text-st-fail" />
        <bdi className="min-w-0 [overflow-wrap:anywhere]">{detail}</bdi>
      </p>
      {next ? <p className="text-graphite">{next}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}
