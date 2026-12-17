import { useState } from "react";

import { CONTRACT_GAPS } from "@/api/gaps";
import { useHealth } from "@/api/queries";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";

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
      <code className="rounded-[var(--radius-control)] border border-edge bg-sheet px-2.5 py-1.5 font-mono text-sm">{command}</code>
      <Button size="sm" onClick={() => void copy()}>
        Copy command
      </Button>
      <span role="status" className="text-sm text-graphite">
        {state === "copied" ? "Copied." : state === "failed" ? "Copy did not work here. Select the command and copy it yourself." : ""}
      </span>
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
      {health.isPending ? <p className="text-graphite">Asking the server.</p> : null}

      {health.data ? (
        <div className="grid max-w-[68ch] gap-6">
          {authOnly ? (
            <Note title="The server shares intel details only with a token.">
              Add the API token in <a className="text-pencil underline underline-offset-[3px]" href="#/settings">Settings</a>.
            </Note>
          ) : typeof age === "number" && Number.isFinite(age) ? (
            <section aria-labelledby="intel-age">
              <h2 id="intel-age" className="font-semibold">
                Snapshot is {ageWords(Math.max(0, age))}
              </h2>
              <p className="mt-1 text-graphite">
                {age > STALE_DAYS
                  ? "That is over a week. Exploit and severity data change daily, so update it before a triage run."
                  : "Recent enough for triage."}
              </p>
            </section>
          ) : (
            <section aria-labelledby="intel-age">
              <h2 id="intel-age" className="font-semibold">
                No intel snapshot yet
              </h2>
              <p className="mt-1 text-graphite">Findings are not matched against known vulnerabilities until there is one.</p>
            </section>
          )}

          {problems.length ? (
            <section aria-labelledby="intel-problems">
              <h2 id="intel-problems" className="font-semibold">
                Problems the server reports
              </h2>
              <ul className="mt-2 grid list-disc gap-1 pl-5">
                {problems.map((line) => (
                  <li key={line}>
                    <bdi>{line}</bdi>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          <section aria-labelledby="intel-update" className="grid gap-2">
            <h2 id="intel-update" className="font-semibold">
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
