import { EqualsIcon, MinusIcon, PlusIcon, type Icon } from "@phosphor-icons/react";
import { useId, useMemo, useState } from "react";
import { useSearchParams } from "react-router";

import type { DiffFilter, Finding, RunStatus } from "@/api/contract";
import { CONTRACT_GAPS } from "@/api/gaps";
import { useRunDiff, useRuns } from "@/api/queries";
import { DimensionBar } from "@/components/DimensionBar";
import { Ident } from "@/components/Ident";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { SkeletonRows } from "@/components/Skeleton";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { NativeSelect } from "@/components/ui/input";
import { linkClass, rowLinkClass } from "@/components/ui/link";
import { RunDiff, type DiffGroup } from "@/domain/diff";
import { cn } from "@/lib/cn";
import { Timestamp } from "@/lib/time";

/** Finished runs, newest first; only those have stored findings to compare. */
function finishedRuns(runs: readonly RunStatus[]): RunStatus[] {
  return runs
    .filter((run) => run.state === "succeeded" || run.state === "failed")
    .sort((a, b) => (Timestamp.parse(b.created)?.getTime() ?? 0) - (Timestamp.parse(a.created)?.getTime() ?? 0));
}

/** True when an older run with the same name exists, so the server had something to compare with. */
function hasPrevious(run: RunStatus, runs: readonly RunStatus[]): boolean {
  const created = Timestamp.parse(run.created)?.getTime() ?? 0;
  return runs.some(
    (other) =>
      other.run_id !== run.run_id && other.name === run.name && (Timestamp.parse(other.created)?.getTime() ?? 0) <= created,
  );
}

function Row({ finding, runId, linked }: { finding: Finding; runId: string; linked: boolean }) {
  const title = <bdi className="line-clamp-2 [overflow-wrap:anywhere]">{finding.title}</bdi>;
  return (
    <li className="grid grid-cols-[1.125rem_4.125rem_minmax(0,1fr)] gap-x-2 gap-y-0.5 border-b border-rule py-2.5 sm:grid-cols-[1.125rem_4.875rem_minmax(0,1fr)] sm:gap-x-2.5">
      <Seal state={finding.state} size={14} className="h-[1.4375rem] items-center" />
      <SeverityTag value={finding.severity} className="self-start" />
      {linked ? (
        <a className={rowLinkClass} href={`#/runs/${encodeURIComponent(runId)}?f=${encodeURIComponent(finding.fingerprint)}`}>
          {title}
        </a>
      ) : (
        <div>{title}</div>
      )}
      <div className="col-start-3 flex min-w-0 items-baseline gap-2 text-sm text-graphite">
        <bdi className="shrink-0">{finding.tool}</bdi>
        <Ident clamp={1}>{finding.subject}</Ident>
      </div>
    </li>
  );
}

const GROUP_LOOK: Record<DiffFilter, { icon: Icon; tone?: string; fill: string }> = {
  new: { icon: PlusIcon, fill: "var(--ink)" },
  resolved: { icon: MinusIcon, tone: "text-st-ok", fill: "var(--st-ok)" },
  unchanged: { icon: EqualsIcon, fill: "var(--edge)" },
};

function Group({ group, runId, collapsible }: { group: DiffGroup; runId: string; collapsible: boolean }) {
  const [open, setOpen] = useState(!collapsible);
  const listId = useId();
  const headingId = `${listId}-heading`;
  const count = group.findings.length;
  const { icon: GroupIcon, tone } = GROUP_LOOK[group.key];
  return (
    <section aria-labelledby={headingId}>
      <div className="flex min-h-10 flex-wrap items-center gap-x-3 border-b border-ink pb-1.5">
        <h2 id={headingId} className={cn("flex items-center gap-2 text-lg font-medium", tone)}>
          <GroupIcon size={18} weight="bold" aria-hidden="true" />
          <span>
            {group.label} <span className="font-normal text-graphite">({count})</span>
          </span>
        </h2>
        {collapsible && count ? (
          <Button size="sm" aria-expanded={open} aria-controls={listId} onClick={() => setOpen((value) => !value)}>
            {open ? `Hide ${group.label.toLowerCase()}` : `Show ${group.label.toLowerCase()}`}
          </Button>
        ) : null}
      </div>
      {count === 0 ? <p className="py-2 text-graphite">None.</p> : null}
      {count && open ? (
        <ul id={listId} aria-label={group.label}>
          {group.findings.map((finding) => (
            // Resolved findings belong to the previous run, so they do not open in this one.
            <Row key={finding.fingerprint} finding={finding} runId={runId} linked={group.key !== "resolved"} />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function Loading({ children }: { children: string }) {
  return (
    <div>
      <p className="pb-3 text-graphite">{children}</p>
      <SkeletonRows rows={4} />
    </div>
  );
}

/** How much is new, resolved and unchanged, before any list is read. */
function DiffBar({ model }: { model: RunDiff }) {
  const total = model.total();
  return (
    <DimensionBar
      label="Findings by change"
      total={`${total} ${total === 1 ? "finding" : "findings"} across both runs`}
      segments={model.groups().map((group) => ({
        key: group.key,
        label: group.label,
        count: group.findings.length,
        fill: GROUP_LOOK[group.key].fill,
      }))}
    />
  );
}

/**
 * What changed in a run compared with the previous run of the same name: new findings
 * first, then resolved, then unchanged (collapsed). Hypotheses are never part of a diff.
 */
export function DiffView() {
  const [params, setParams] = useSearchParams();
  const runs = useRuns();
  const finished = useMemo(() => finishedRuns(runs.data ?? []), [runs.data]);
  const asked = params.get("run");
  const chosen = finished.find((run) => run.run_id === asked) ?? (asked ? null : (finished[0] ?? null));
  const runId = chosen?.run_id ?? null;
  const diff = useRunDiff(runId);
  const model = useMemo(() => new RunDiff(diff.groups), [diff.groups]);
  const first = chosen ? !hasPrevious(chosen, runs.data ?? []) : false;

  const pick = (value: string) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (value) next.set("run", value);
        else next.delete("run");
        return next;
      },
      { replace: true },
    );

  return (
    <>
      <PageHeader title="Diff" lede="What changed since the previous run of the same name." />
      <div className="grid gap-7">
        {runs.error ? <ErrorNote error={runs.error} /> : null}
        {runs.isPending ? <Loading>Loading runs.</Loading> : null}
        {runs.isSuccess && finished.length === 0 ? (
          <Note title="No finished runs yet.">
            A diff needs a finished run. <a className={linkClass} href="#/launch">Launch a run</a> and come back when it is
            done.
          </Note>
        ) : null}

        {finished.length ? (
          <div className="max-w-xl">
            <Field label="Run" id="diff-run" hint={CONTRACT_GAPS.diffBaseline}>
              {(control) => (
                <NativeSelect {...control} value={runId ?? ""} onChange={(event) => pick(event.target.value)}>
                  {chosen ? null : <option value="">Pick a finished run</option>}
                  {finished.map((run) => (
                    <option key={run.run_id} value={run.run_id}>
                      {run.name} ({Timestamp.format(run.created)})
                    </option>
                  ))}
                </NativeSelect>
              )}
            </Field>
          </div>
        ) : null}

        {asked && runs.isSuccess && !chosen ? (
          <Note title="That run is not finished or does not exist.">Pick a finished run above.</Note>
        ) : null}

        {runId ? (
          <>
            <p className="text-graphite">Hypotheses are never part of a diff. They are model claims no check confirmed.</p>
            {diff.error ? <ErrorNote error={diff.error} /> : null}
            {diff.isPending ? <Loading>Comparing runs.</Loading> : null}
            {!diff.isPending && !diff.error ? (
              <>
                {first ? <Note title={`First run of ${chosen?.name ?? "this name"}: everything is new.`} /> : null}
                {!first && model.isQuiet() ? <Note title="Nothing changed since the previous run." /> : null}
                <DiffBar model={model} />
                {model.groups().map((group) => (
                  <Group key={group.key} group={group} runId={runId} collapsible={group.key === "unchanged"} />
                ))}
              </>
            ) : null}
          </>
        ) : null}
      </div>
    </>
  );
}
