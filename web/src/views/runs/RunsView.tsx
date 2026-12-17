import { useState } from "react";
import { Link } from "react-router";

import type { ReconciliationState, RunKind, RunState, RunStatus } from "@/api/contract";
import { useRunsPage } from "@/api/queries";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Seal } from "@/components/Seal";
import { buttonVariants, Button } from "@/components/ui/button";
import { NativeSelect } from "@/components/ui/input";
import { ReconciliationInfo } from "@/domain/reconciliation";
import { Timestamp } from "@/lib/time";

const PAGE = 50;
const MAX = 500;

const STATE_WORDS: Record<string, string> = {
  queued: "Queued",
  running: "Running",
  succeeded: "Finished",
  failed: "Failed",
};

function Counts({ run }: { run: RunStatus }) {
  const entries = Object.entries(run.finding_counts ?? {})
    .filter(([, count]) => typeof count === "number" && count > 0)
    .sort(([a], [b]) => ReconciliationInfo.of(a).order - ReconciliationInfo.of(b).order) as [ReconciliationState, number][];
  if (!entries.length) return <span className="text-graphite">None</span>;
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1" aria-label="Findings by state">
      {entries.map(([state, count]) => (
        <li key={state} className="inline-flex items-center gap-1">
          <Seal state={state} size={12} />
          <span className="tabular-nums">{count}</span>
        </li>
      ))}
    </ul>
  );
}

/** Every run the server knows, newest first, with a way into each. */
export function RunsView() {
  const [state, setState] = useState<RunState | "">("");
  const [kind, setKind] = useState<RunKind | "">("");
  const [limit, setLimit] = useState(PAGE);
  const runs = useRunsPage(state, kind, limit);
  const rows = runs.data ?? [];
  const more = rows.length >= limit && limit < MAX;
  const filtered = Boolean(state || kind);

  return (
    <>
      <PageHeader
        title="Runs"
        lede="Tool scans and workflow runs, newest first."
        actions={
          <Link to="/launch" className={buttonVariants({ variant: "primary" })}>
            Launch a run
          </Link>
        }
      />
      <div role="search" aria-label="Filter runs" className="flex flex-wrap items-end gap-3 pb-4">
        <div className="grid gap-1">
          <label htmlFor="runs-state" className="text-sm text-graphite">
            State
          </label>
          <NativeSelect
            id="runs-state"
            className="w-40"
            value={state}
            onChange={(event) => {
              setState(event.target.value as RunState | "");
              setLimit(PAGE);
            }}
          >
            <option value="">Any</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="succeeded">Finished</option>
            <option value="failed">Failed</option>
          </NativeSelect>
        </div>
        <div className="grid gap-1">
          <label htmlFor="runs-kind" className="text-sm text-graphite">
            Kind
          </label>
          <NativeSelect
            id="runs-kind"
            className="w-40"
            value={kind}
            onChange={(event) => {
              setKind(event.target.value as RunKind | "");
              setLimit(PAGE);
            }}
          >
            <option value="">Any</option>
            <option value="tool">Tool</option>
            <option value="workflow">Workflow</option>
          </NativeSelect>
        </div>
      </div>

      {runs.error ? <ErrorNote error={runs.error} /> : null}
      {runs.isPending ? <p className="text-graphite">Loading runs.</p> : null}
      {runs.isSuccess && rows.length === 0 ? (
        filtered ? (
          <Note title="No runs match these filters." />
        ) : (
          <Note
            title="No runs yet."
            action={
              <Link to="/launch" className={buttonVariants({ variant: "primary" })}>
                Launch a run
              </Link>
            }
          >
            Start a tool scan or a workflow and it shows up here.
          </Note>
        )
      ) : null}

      {rows.length ? (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">Runs, newest first</caption>
            <thead className="text-sm text-graphite">
              <tr className="border-b border-rule">
                <th scope="col" className="py-2 pr-4 font-normal">
                  Name
                </th>
                <th scope="col" className="py-2 pr-4 font-normal">
                  Kind
                </th>
                <th scope="col" className="py-2 pr-4 font-normal">
                  State
                </th>
                <th scope="col" className="py-2 pr-4 font-normal">
                  Created
                </th>
                <th scope="col" className="py-2 pr-4 font-normal">
                  Findings
                </th>
                <th scope="col" className="py-2 pr-4 font-normal">
                  Hypotheses
                </th>
                <th scope="col" className="py-2 font-normal">
                  Exit code
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((run) => (
                <tr key={run.run_id} className="border-b border-rule align-top">
                  <th scope="row" className="py-3 pr-4 font-medium">
                    <Link to={`/runs/${encodeURIComponent(run.run_id)}`} className="text-ink underline decoration-rule underline-offset-[3px] hover:decoration-ink">
                      <bdi>{run.name}</bdi>
                    </Link>
                    <div className="font-mono text-xs font-normal text-graphite">{run.run_id}</div>
                  </th>
                  <td className="py-3 pr-4">{run.kind === "workflow" ? "Workflow" : run.kind === "tool" ? "Tool" : "Unknown"}</td>
                  <td className="py-3 pr-4">
                    <span className={run.state === "failed" ? "font-medium text-sev-critical" : undefined}>
                      {STATE_WORDS[run.state] ?? "Unknown state"}
                    </span>
                    {run.error ? (
                      <div className="max-w-64 text-sm text-graphite">
                        <bdi className="line-clamp-2">{run.error.detail}</bdi>
                      </div>
                    ) : null}
                  </td>
                  <td className="py-3 pr-4 whitespace-nowrap">{Timestamp.format(run.created)}</td>
                  <td className="py-3 pr-4">
                    <Counts run={run} />
                  </td>
                  <td className="py-3 pr-4 tabular-nums">{run.hypothesis_count ?? 0}</td>
                  <td className="py-3 tabular-nums">{typeof run.exit_code === "number" ? run.exit_code : <span className="text-graphite">None yet</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {more ? (
        <div className="pt-4">
          <Button onClick={() => setLimit((current) => Math.min(MAX, current + PAGE))} disabled={runs.isFetching}>
            Show older runs
          </Button>
        </div>
      ) : null}
      {rows.length >= MAX ? <p className="pt-4 text-sm text-graphite">Showing the newest {MAX} runs. Filter by state or kind to see others.</p> : null}
    </>
  );
}
