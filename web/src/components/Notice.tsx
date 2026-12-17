import type { ReactNode } from "react";

import { ApiError } from "@/api/errors";
import { cn } from "@/lib/cn";

/** A quiet block of text that explains a situation: empty lists, gaps in the API, notes. */
export function Note({ title, children, action, className }: { title?: ReactNode; children?: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={cn("max-w-[64ch] border-l-2 border-rule py-1 pl-4", className)}>
      {title ? <p className="font-medium text-ink">{title}</p> : null}
      {children ? <div className="mt-1 text-graphite">{children}</div> : null}
      {action ? <div className="mt-3">{action}</div> : null}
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
        This server needs an API token. Add it in <a className="text-pencil underline underline-offset-[3px]" href="#/settings">Settings</a>.
      </>
    ) : null;
  return (
    <div role="alert" className={cn("max-w-[64ch] border-l-2 border-sev-critical py-1 pl-4", className)}>
      <p className="font-medium text-ink">
        <bdi>{detail}</bdi>
      </p>
      {next ? <p className="mt-1 text-graphite">{next}</p> : null}
      {action ? <div className="mt-3">{action}</div> : null}
    </div>
  );
}
