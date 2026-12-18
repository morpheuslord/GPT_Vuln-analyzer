import { useMemo } from "react";
import { useParams, useSearchParams } from "react-router";

import type { Finding, RunStatus } from "@/api/contract";
import { ApiError } from "@/api/errors";
import { useRun, useRunFindings } from "@/api/queries";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { CoverageText } from "@/domain/coverage";
import { LedgerView } from "@/domain/ledger";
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

const STATE_WORDS: Record<string, string> = {
  queued: "Queued",
  running: "Running",
  succeeded: "Finished",
  failed: "Failed",
};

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

const linkClass = "text-pencil underline underline-offset-[3px]";

/**
 * One run: its header, the live progress matrix and task bars, and the ledger, hypotheses and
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
        <p className="mt-1.5 flex flex-wrap items-baseline gap-x-5 gap-y-1 text-graphite">
          <span className="font-medium text-ink">{status ? (STATE_WORDS[status.state] ?? "Unknown state") : "Loading"}</span>
          {status?.started ? <span>Started {Timestamp.format(status.started)}</span> : null}
          {status?.finished ? <span>Took {Timestamp.duration(status.started, status.finished) ?? "an unknown time"}</span> : null}
          {typeof status?.exit_code === "number" ? <span>Exit code {status.exit_code}</span> : null}
          <span className="font-mono text-sm">{runId}</span>
        </p>
        <p role="status" className="mt-1 text-sm font-medium text-sev-medium empty:hidden">
          {!finished && stream === "reconnecting" ? "Reconnecting" : ""}
        </p>
      </PageHeader>

      {stream === "unauthorized" ? (
        <ErrorNote className="mb-6" error={new ApiError(401, "unauthorized", "Live updates need the API token.", "events")} />
      ) : null}
      {stream === "failed" && !finished ? (
        <Note className="mb-6" title="Live updates stopped.">
          The page still checks the run every few seconds and shows its findings when it ends.
        </Note>
      ) : null}
      {status?.error ? (
        <ErrorNote className="mb-6" error={new ApiError(0, status.error.code, status.error.detail, "run")} />
      ) : null}

      <ProgressMatrix progress={progress} runFinished={finished} />
      <LiveProgress progress={progress} runFinished={finished} />
      {modelOff ? (
        <p className="mt-2 text-graphite">Model analysis was off for this run.</p>
      ) : null}

      {errors.length ? (
        <section aria-label="Parts that failed" className="mt-6 max-w-[72ch] border-l-2 border-sev-medium py-1 pl-4">
          <p className="font-medium">Some parts of this run did not complete. The rest of the results stand.</p>
          <ul className="mt-1 grid gap-0.5 text-sm">
            {errors.map(([key, message]) => (
              <li key={key}>
                <bdi className="font-mono">{key}</bdi>: <bdi>{message}</bdi>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <CoveragePanel coverage={coverage} noFindings={noFindings} />

      {stored.error && !notReadyYet ? <ErrorNote className="mt-6" error={stored.error} /> : null}
      {storedData?.truncated ? <p className="mt-6 text-sm text-graphite">Showing the first 20 000 findings.</p> : null}
      {!finished && status ? (
        <p className="mt-6 text-sm text-graphite">The run is still going. Findings appear here as the server reports them.</p>
      ) : null}

      <Tabs value={tab} onValueChange={changeTab} className="mt-8">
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
    </>
  );
}
