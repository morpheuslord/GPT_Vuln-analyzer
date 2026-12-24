import { useMemo } from "react";
import { useParams, useSearchParams } from "react-router";

import type { Finding, RunStatus } from "@/api/contract";
import { ApiError } from "@/api/errors";
import { useRun, useRunFindings } from "@/api/queries";
import { Ident } from "@/components/Ident";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { RunStateTag } from "@/components/RunStateTag";
import { Skeleton, SkeletonRows } from "@/components/Skeleton";
import { TitleBlock, type TitleBlockCell } from "@/components/TitleBlock";
import { linkClass } from "@/components/ui/link";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { CoverageText } from "@/domain/coverage";
import { LedgerView } from "@/domain/ledger";
import type { RunProgress } from "@/domain/progress";
import { Timestamp } from "@/lib/time";

import { CoveragePanel } from "./CoveragePanel";
import { DisagreementsPanel } from "./DisagreementsPanel";
import { HypothesesPanel } from "./HypothesesPanel";
import { LedgerPanel } from "./LedgerPanel";
import { LiveProgress } from "./LiveProgress";
import { ProgressMatrix } from "./ProgressMatrix";
import { useRunProgress } from "./useRunProgress";

const TABS = ["ledger", "hypotheses", "disagreements"] as const;
type Tab = (typeof TABS)[number];

/** Blocks of the page under each other, on the page grid. */
const STACK = "grid grid-cols-1 gap-5.5 md:gap-7";

function isFinished(run: RunStatus | undefined): boolean {
  return run?.state === "succeeded" || run?.state === "failed";
}

/** Split what the server sent: hypotheses never sit in the ledger, whichever list they came in. */
function split(items: readonly Finding[], hypotheses: readonly Finding[]): { ledger: Finding[]; hypotheses: Finding[] } {
  const ledger: Finding[] = [];
  const extra: Finding[] = [];
  for (const finding of items) (finding.state === "LLM_ONLY_UNVERIFIED" ? extra : ledger).push(finding);
  const seen = new Set(hypotheses.map((finding) => finding.fingerprint));
  return { ledger, hypotheses: [...hypotheses, ...extra.filter((finding) => !seen.has(finding.fingerprint))] };
}

/** The run's facts, each only once it is known: a running run has a step, a finished one took a while. */
function factsOf(runId: string, run: RunStatus, progress: RunProgress): TitleBlockCell[] {
  const finished = isFinished(run);
  const cells: TitleBlockCell[] = [{ label: "State", value: <RunStateTag state={run.state} /> }];
  if (run.started) cells.push({ label: "Started", value: Timestamp.format(run.started) });
  if (run.finished) cells.push({ label: "Took", value: Timestamp.duration(run.started, run.finished) ?? "Unknown" });
  if (!finished && progress.currentStep) cells.push({ label: "Step", value: <Ident>{progress.currentStep}</Ident> });
  if (typeof run.exit_code === "number") cells.push({ label: "Exit code", value: run.exit_code });
  if (!finished) cells.push({ label: "Findings", value: `${progress.findingsSeen} so far` });
  if (finished && progress.stepsStarted > 1) cells.push({ label: "Steps", value: progress.stepsStarted });
  cells.push({ label: "Run", value: <Ident>{runId}</Ident> });
  return cells;
}

/** The page's shape while its run is on the way. */
function RunLoading() {
  return (
    <div className={STACK}>
      <p className="text-graphite">Loading the run.</p>
      <Skeleton className="h-16.5 rounded-[var(--radius-panel)]" />
      <Skeleton className="h-45 rounded-[var(--radius-panel)]" />
      <SkeletonRows rows={4} />
    </div>
  );
}

/** Providers or steps that gave up, said without hiding what the rest of the run found. */
function FailedParts({ errors }: { errors: readonly [string, string][] }) {
  return (
    <section aria-label="Parts that failed">
      <Note tone="warn" title="Some parts of this run did not complete. The rest of the results stand.">
        <ul className="grid gap-0.5 [overflow-wrap:anywhere]">
          {errors.map(([key, message]) => (
            <li key={key}>
              <Ident className="text-ink">{key}</Ident>: <bdi>{message}</bdi>
            </li>
          ))}
        </ul>
      </Note>
    </section>
  );
}

/**
 * One run: its facts, its progress and activity in one frame, and the ledger, hypotheses and
 * disagreements. While the run is going the ledger fills from `finding` events (the
 * findings endpoint answers 409 until it is over); afterwards it comes from the API.
 */
export function RunView() {
  const { runId = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const run = useRun(runId);
  const { progress, stream, liveFindings } = useRunProgress(runId);
  const finished = isFinished(run.data);
  const stored = useRunFindings(runId, finished);

  const tabParam = params.get("tab");
  const tab: Tab = (TABS as readonly string[]).includes(tabParam ?? "") ? (tabParam as Tab) : "ledger";
  const selected = params.get("f");

  const notReadyYet = stored.error instanceof ApiError && stored.error.isNotFinished();
  const storedData = finished && !notReadyYet ? stored.data : undefined;
  const lists = useMemo(
    () => (storedData ? split(storedData.items, storedData.hypotheses) : split(liveFindings, [])),
    [storedData, liveFindings],
  );
  const disagreementCount = useMemo(() => new LedgerView(lists.ledger).disagreements().length, [lists.ledger]);

  const setParam = (key: string, value: string | null, also: Record<string, string | null> = {}) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        for (const [name, item] of Object.entries({ [key]: value, ...also })) {
          if (item) next.set(name, item);
          else next.delete(name);
        }
        return next;
      },
      { replace: true },
    );
  const select = (fingerprint: string | null) => setParam("f", fingerprint);
  const changeTab = (value: string) => setParam("tab", value, { f: null });

  if (run.error) {
    const missing = run.error instanceof ApiError && run.error.isNotFound();
    return (
      <>
        <PageHeader title={missing ? "No such run" : "Run"} />
        <ErrorNote
          error={run.error}
          action={
            <a className={linkClass} href="#/">
              Back to runs
            </a>
          }
        />
      </>
    );
  }

  const status = run.data;
  const providerRows = progress.rows().length - 1;
  const errors = Object.entries(status?.errors ?? {});
  const coverage = finished ? (status?.coverage ?? []) : [];
  const noFindings = finished && storedData !== undefined && lists.ledger.length === 0;
  // No provider row in the stream, and no stored finding carries a model view: nothing was asked.
  const modelOff =
    finished &&
    providerRows === 0 &&
    storedData !== undefined &&
    storedData.items.length > 0 &&
    [...storedData.items, ...storedData.hypotheses].every((finding) => (finding.llm_views ?? []).length === 0);

  return (
    <>
      <PageHeader title={status?.name ?? "Run"}>
        <p role="status" className="mt-1.5 font-medium text-st-warn empty:hidden">
          {!finished && stream === "reconnecting" ? "Reconnecting" : ""}
        </p>
      </PageHeader>
      {!status ? (
        <RunLoading />
      ) : (
        <div className={STACK}>
          <TitleBlock cells={factsOf(runId, status, progress)} />
          {stream === "unauthorized" ? (
            <ErrorNote error={new ApiError(401, "unauthorized", "Live updates need the API token.", "events")} />
          ) : null}
          {stream === "failed" && !finished ? (
            <Note tone="warn" title="Live updates stopped.">
              The page still checks the run every few seconds and shows its findings when it ends.
            </Note>
          ) : null}
          {status.error ? <ErrorNote error={new ApiError(0, status.error.code, status.error.detail, "run")} /> : null}
          {errors.length ? <FailedParts errors={errors} /> : null}

          <LiveProgress progress={progress} runFinished={finished}>
            <ProgressMatrix progress={progress} runFinished={finished} runFailed={status.state === "failed"} />
            {modelOff ? <p className="text-graphite">Model analysis was off for this run.</p> : null}
          </LiveProgress>

          <CoveragePanel coverage={coverage} noFindings={noFindings} />

          {stored.error && !notReadyYet ? <ErrorNote error={stored.error} /> : null}
          {storedData?.truncated ? <p className="text-sm text-graphite">Showing the first 20 000 findings.</p> : null}
          {!finished ? (
            <p className="text-graphite">The run is still going. Findings appear here as the server reports them.</p>
          ) : null}

          <Tabs value={tab} onValueChange={changeTab}>
            <TabsList aria-label="Run results">
              <TabsTrigger value="ledger">
                Ledger <span className="text-graphite tabular-nums">{lists.ledger.length}</span>
              </TabsTrigger>
              <TabsTrigger value="hypotheses">
                Hypotheses <span className="text-graphite tabular-nums">{lists.hypotheses.length}</span>
              </TabsTrigger>
              <TabsTrigger value="disagreements">
                Disagreements <span className="text-graphite tabular-nums">{disagreementCount}</span>
              </TabsTrigger>
            </TabsList>
            <TabsContent value="ledger">
              <LedgerPanel
                findings={lists.ledger}
                selected={selected}
                onSelect={select}
                label="Findings"
                idPrefix="ledger"
                empty={
                  <Note title={finished ? "No findings." : "No findings yet."}>
                    {finished && coverage.length ? (
                      <ul className="grid gap-0.5">
                        {coverage.map((report, index) => (
                          <li key={`${report.tool}-${index}`}>
                            <bdi>{new CoverageText(report).noFindings()}</bdi>
                          </li>
                        ))}
                      </ul>
                    ) : finished ? (
                      "No rule or verified model claim raised anything in this run."
                    ) : (
                      "Findings appear here as the run reports them."
                    )}
                  </Note>
                }
              />
            </TabsContent>
            <TabsContent value="hypotheses">
              <HypothesesPanel hypotheses={lists.hypotheses} selected={selected} onSelect={select} />
            </TabsContent>
            <TabsContent value="disagreements">
              <DisagreementsPanel findings={lists.ledger} selected={selected} onSelect={select} />
            </TabsContent>
          </Tabs>
        </div>
      )}
    </>
  );
}
