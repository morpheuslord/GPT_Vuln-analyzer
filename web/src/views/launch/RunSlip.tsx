import { useId } from "react";

import { Ident } from "@/components/Ident";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";

import type { SlipLine, SlipRow } from "./runSummary";

function Line({ line }: { line: SlipLine }) {
  return (
    <span className={cn("flex flex-wrap items-baseline gap-x-1.5", line.look === "missing" && "font-normal text-graphite")}>
      {line.name ? <span className="font-normal">{line.name} </span> : null}
      {line.look === "code" ? <Ident clamp={2} className="min-w-0">{line.text}</Ident> : <bdi className="min-w-0 [overflow-wrap:anywhere]">{line.text}</bdi>}
    </span>
  );
}

/** The run as it will be sent, kept in sight beside the form with the button that sends it. */
export function RunSlip({ rows, submitting }: { rows: readonly SlipRow[]; submitting: boolean }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="overflow-hidden rounded-[var(--radius-panel)] border border-ink bg-paper">
      <h2 id={id} className="px-4.5 pt-3.5 text-md font-medium">
        This run
      </h2>
      <dl className="grid gap-2.5 px-4.5 py-3.5">
        {rows.map((row) => (
          <div key={row.label} className="min-w-0">
            <dt className="text-sm leading-[1.125rem] text-graphite">{row.label}</dt>
            <dd className="font-medium">
              {row.lines.map((line, index) => (
                <Line key={`${line.name ?? ""}-${index}`} line={line} />
              ))}
            </dd>
          </div>
        ))}
      </dl>
      <div className="border-t border-rule bg-sheet px-4.5 py-3.5">
        <Button type="submit" variant="primary" disabled={submitting} className="w-full">
          {submitting ? "Starting the run" : "Start run"}
        </Button>
      </div>
    </section>
  );
}
