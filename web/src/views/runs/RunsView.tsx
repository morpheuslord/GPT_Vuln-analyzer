import { PlayIcon } from "@phosphor-icons/react";
import { useState } from "react";
import { Link } from "react-router";

import type { ReconciliationState, RunKind, RunState, RunStatus } from "@/api/contract";
import { useRunsPage } from "@/api/queries";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { RunStateTag } from "@/components/RunStateTag";
import { Seal } from "@/components/Seal";
import { SkeletonRows } from "@/components/Skeleton";
import { TitleBlock } from "@/components/TitleBlock";
import { buttonVariants, Button } from "@/components/ui/button";
import { NativeSelect } from "@/components/ui/input";
import { rowLinkClass } from "@/components/ui/link";
import { ReconciliationInfo } from "@/domain/reconciliation";
import { cn } from "@/lib/cn";
import { Timestamp } from "@/lib/time";

const PAGE = 50;
const MAX = 500;

function Counts({ run }: { run: RunStatus }) {
  const entries = Object.entries(run.finding_counts ?? {})
    .filter(([, count]) => typeof count === "number" && count > 0)
    .sort(([a], [b]) => ReconciliationInfo.of(a).order - ReconciliationInfo.of(b).order) as [ReconciliationState, number][];
  if (!entries.length) return <span className="text-graphite">None</span>;
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1" aria-label="Findings by state">
      {entries.map(([state, count]) => (
        <li key={state} className="inline-flex items-center gap-1">
          <Seal state={state} size={14} />
          <span className="tabular-nums">{count}</span>
        </li>
      ))}
    </ul>
  );
}

/** The runs on screen in five numbers, so what needs a person shows before any row is read. */
function Summary({ runs }: { runs: readonly RunStatus[] }) {
  const inState = (state: RunState) => runs.filter((run) => run.state === state).length;
  const sum = (pick: (run: RunStatus) => number | undefined) => runs.reduce((total, run) => total + (pick(run) ?? 0), 0);
  return (
    <TitleBlock
      size="lg"
      className="mb-7"
      cells={[
        { label: "Runs shown", value: runs.length },
        { label: "Running", value: inState("running") },
        { label: "Failed", value: inState("failed") },
        { label: "Conflicts to review", value: sum((run) => run.finding_counts?.CONFLICT) },
        { label: "Hypotheses", value: sum((run) => run.hypothesis_count) },
      ]}
    />
  );
}

/** Under the state: how long a finished run took, or why it failed. */
function StateNote({ run }: { run: RunStatus }) {
  if (run.error) {
    return (
      <div className="max-w-36 text-sm text-graphite md:max-w-72">
        <bdi className="line-clamp-4 md:line-clamp-2">{run.error.detail}</bdi>
      </div>
    );
  }
  const took = run.finished ? Timestamp.duration(run.started, run.finished) : null;
  return took ? <div className="text-sm text-graphite">Took {took}</div> : null;
}

const headClass = "py-2 pr-4 font-normal";
const cellClass = "max-md:p-0 md:py-3 md:pr-4";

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
            <PlayIcon size={18} aria-hidden="true" />
            Launch a run
          </Link>
        }
      />
      {rows.length ? <Summary runs={rows} /> : null}
      <div role="search" aria-label="Filter runs" className="flex items-end gap-3 pb-5">
        <div className="grid gap-1.5 max-sm:flex-1">
          <label htmlFor="runs-state" className="text-sm font-medium">
            State
          </label>
          <NativeSelect
            id="runs-state"
            className="sm:w-40"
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
        <div className="grid gap-1.5 max-sm:flex-1">
          <label htmlFor="runs-kind" className="text-sm font-medium">
            Kind
          </label>
          <NativeSelect
            id="runs-kind"
            className="sm:w-40"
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
      {runs.isPending ? (
        <>
          <p className="pb-3 text-graphite">Loading runs.</p>
          <SkeletonRows />
        </>
      ) : null}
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
        // On a phone each row is laid out as a short stacked entry; it stays a table row underneath.
        <table className="w-full border-collapse text-left max-md:block">
          <caption className="sr-only">Runs, newest first</caption>
          <thead className="text-sm text-graphite max-md:sr-only">
            <tr className="border-b border-ink">
              <th scope="col" className={headClass}>
                Name
              </th>
              <th scope="col" className={headClass}>
                State
              </th>
              <th scope="col" className={cn(headClass, "max-lg:sr-only")}>
                Kind
              </th>
              <th scope="col" className={headClass}>
                Started
              </th>
              <th scope="col" className={headClass}>
                Findings
              </th>
              <th scope="col" className={cn(headClass, "text-right")}>
                Hypotheses
              </th>
              <th scope="col" className={cn(headClass, "pr-0 text-right")}>
                Exit code
              </th>
            </tr>
          </thead>
          <tbody className="max-md:block max-md:border-t max-md:border-ink">
            {rows.map((run) => (
              <tr
                key={run.run_id}
                className="border-b border-rule align-top hover:bg-sheet max-md:grid max-md:grid-cols-[minmax(0,1fr)_auto] max-md:gap-x-4 max-md:gap-y-1.5 max-md:py-3"
              >
                <th scope="row" className={cn(cellClass, "font-normal")}>
                  <Link to={`/runs/${encodeURIComponent(run.run_id)}`} className={cn(rowLinkClass, "font-medium [overflow-wrap:anywhere]")}>
                    <bdi>{run.name}</bdi>
                  </Link>
                  <div className="font-mono text-xs text-graphite">{run.run_id}</div>
                </th>
                <td className={cn(cellClass, "max-md:text-right")}>
                  <RunStateTag state={run.state} />
                  <StateNote run={run} />
                </td>
                <td className={cn(cellClass, "max-lg:sr-only")}>{run.kind === "workflow" ? "Workflow" : run.kind === "tool" ? "Tool" : "Unknown"}</td>
                <td className={cn(cellClass, "md:whitespace-nowrap max-md:text-sm max-md:text-graphite")} title={Timestamp.format(run.started)}>
                  {Timestamp.short(run.started)}
                </td>
                <td className={cn(cellClass, "max-md:justify-self-end")}>
                  <Counts run={run} />
                </td>
                <td className={cn(cellClass, "text-right max-md:sr-only")}>{run.hypothesis_count ?? 0}</td>
                <td className={cn(cellClass, "text-right max-md:sr-only md:pr-0")}>
                  {typeof run.exit_code === "number" ? run.exit_code : <span className="text-graphite">None yet</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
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
