import { CopyIcon } from "@phosphor-icons/react";
import { useRef, useState } from "react";

import { CONTRACT_GAPS } from "@/api/gaps";
import { useHealth } from "@/api/queries";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Skeleton } from "@/components/Skeleton";
import { Ticks } from "@/components/Ticks";
import { Button } from "@/components/ui/button";
import { linkClass } from "@/components/ui/link";
import { cn } from "@/lib/cn";
import { gsap, motionAllowed, useGSAP } from "@/lib/motion";

const UPDATE_COMMAND = "gva intel update";
const STALE_DAYS = 7;

/** Words for the snapshot's age; the API gives whole or fractional days. */
function ageWords(days: number): string {
  if (days < 1) return "less than a day old";
  const whole = Math.floor(days);
  return `${whole} ${whole === 1 ? "day" : "days"} old`;
}

/** Problems the server reports that are about intel data, matched by plain words. */
function intelProblems(problems: readonly string[]): string[] {
  return problems.filter((line) => /intel|nvd|osv|kev|epss|cve|snapshot/i.test(line));
}

function CopyCommand({ command }: { command: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setState("copied");
    } catch {
      setState("failed");
    }
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <code className="inline-flex h-10 items-center rounded-[var(--radius-control)] border border-edge bg-sheet px-3 font-mono text-sm">{command}</code>
      <Button onClick={() => void copy()}>
        <CopyIcon size={18} aria-hidden="true" />
        Copy command
      </Button>
      <span role="status" className="text-sm text-graphite">
        {state === "copied" ? "Copied." : state === "failed" ? "Copy did not work here. Select the command and copy it yourself." : ""}
      </span>
    </div>
  );
}

/**
 * The age on a ruler twice as long as the limit, so how far past it (or how much is left) can be
 * seen. The heading and the sentence above it say the same in words.
 */
function AgeRuler({ days }: { days: number }) {
  const root = useRef<HTMLDivElement>(null);
  const span = STALE_DAYS * 2;
  const position = `${(Math.min(days, span) / span) * 100}%`;

  useGSAP(
    () => {
      if (!motionAllowed()) return;
      // The needle travels from today to its place, over the ruler's own width.
      gsap.from("[data-needle]", { x: () => -(root.current?.clientWidth ?? 0) * (Math.min(days, span) / span), duration: 0.6 });
    },
    { scope: root },
  );

  return (
    <div ref={root} aria-hidden="true" className="relative mt-4 h-22 text-graphite">
      <div className="absolute inset-x-0 bottom-6 h-3 border-b border-ink text-ink">
        <Ticks count={span} className="absolute bottom-0 h-1.5 w-full overflow-visible" />
      </div>
      <div className="absolute bottom-6 left-1/2 h-13.5 border-l border-dashed border-ink pl-1.5 text-sm/4">{STALE_DAYS}-day limit</div>
      <div data-needle style={{ left: position }} className={cn("absolute bottom-6 h-7 w-1 -translate-x-1/2", days > STALE_DAYS ? "bg-st-warn" : "bg-st-ok")} />
      <span className="absolute bottom-0 left-0 text-xs">today</span>
      <span className="absolute bottom-0 left-1/2 -translate-x-1/2 text-xs">{STALE_DAYS}</span>
      <span className="absolute right-0 bottom-0 text-xs">{days > span ? `over ${span} days` : `${span} days`}</span>
    </div>
  );
}

/**
 * How fresh the vulnerability intel on the server is. The API reports one age for the
 * whole snapshot; the rest lives in `gva intel status` on the server.
 */
export function IntelView() {
  const health = useHealth();
  const age = health.data?.intel_age_days;
  const problems = intelProblems(health.data?.problems ?? []);
  const authOnly = health.data?.auth_required && age === undefined && !health.data.providers_usable;

  return (
    <>
      <PageHeader title="Intel" lede="The vulnerability data the server matches findings against." />
      {health.error ? <ErrorNote error={health.error} /> : null}
      {health.isPending ? <div className="grid max-w-[45rem] gap-3">
          <p className="text-graphite">Asking the server.</p>
          <Skeleton className="h-8 w-2/3" />
          <Skeleton className="h-20" />
        </div> : null}

      {health.data ? (
        <div className="grid max-w-[45rem] gap-7">
          {authOnly ? (
            <Note title="The server shares intel details only with a token.">
              Add the API token in <a className={linkClass} href="#/settings">Settings</a>.
            </Note>
          ) : typeof age === "number" && Number.isFinite(age) ? (
            <section aria-labelledby="intel-age">
              <h2 id="intel-age" className="text-xl font-medium">
                Snapshot is {ageWords(Math.max(0, age))}
              </h2>
              <p className="mt-1 text-graphite">
                {age > STALE_DAYS
                  ? "That is over a week. Exploit and severity data change daily, so update it before a triage run."
                  : "Recent enough for triage."}
              </p>
              <AgeRuler days={Math.max(0, age)} />
            </section>
          ) : (
            <section aria-labelledby="intel-age">
              <h2 id="intel-age" className="text-xl font-medium">
                No intel snapshot yet
              </h2>
              <p className="mt-1 text-graphite">Findings are not matched against known vulnerabilities until there is one.</p>
            </section>
          )}

          {problems.length ? (
            <section aria-labelledby="intel-problems">
              <Note
                tone="warn"
                title={
                  <h2 id="intel-problems" className="font-medium">
                    Problems the server reports
                  </h2>
                }
              >
                <ul className="grid gap-1">
                  {problems.map((line) => (
                    <li key={line}>
                      <bdi>{line}</bdi>
                    </li>
                  ))}
                </ul>
              </Note>
            </section>
          ) : null}

          <section aria-labelledby="intel-update" className="grid gap-2">
            <h2 id="intel-update" className="text-lg font-medium">
              Update on the server
            </h2>
            <p className="text-graphite">Run this where GVA is installed. It downloads public data only.</p>
            <CopyCommand command={UPDATE_COMMAND} />
          </section>

          <Note>{CONTRACT_GAPS.intelSources}</Note>
        </div>
      ) : null}
    </>
  );
}
