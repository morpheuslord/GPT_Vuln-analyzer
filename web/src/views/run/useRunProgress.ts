import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import type { Finding, RunEvent } from "@/api/contract";
import { RunEventStream, type StreamStatus } from "@/api/events";
import { queryKeys, useClient } from "@/api/queries";
import { RunProgress } from "@/domain/progress";

export interface RunProgressState {
  progress: RunProgress;
  stream: StreamStatus;
  /** Findings from `finding` events, once each, for the ledger while the API still answers 409. */
  liveFindings: Finding[];
}

/**
 * A finding carried by a `finding` event, with list fields defaulted so a server that
 * leaves one out cannot crash the ledger. Null when the payload is not a finding at all.
 */
export function findingFromEvent(event: RunEvent): Finding | null {
  const raw = event.data?.finding;
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const candidate = raw as Record<string, unknown>;
  if (typeof candidate.fingerprint !== "string" || !candidate.fingerprint) return null;
  const text = (key: string) => (typeof candidate[key] === "string" ? (candidate[key] as string) : "");
  const list = (key: string) => (Array.isArray(candidate[key]) ? (candidate[key] as unknown[]) : []);
  return {
    ...(candidate as unknown as Finding),
    tool: text("tool"),
    subject: text("subject"),
    title: text("title"),
    summary: text("summary"),
    state: (typeof candidate.state === "string" ? candidate.state : "UNKNOWN") as Finding["state"],
    fact_refs: list("fact_refs") as string[],
    evidence_refs: list("evidence_refs") as string[],
    llm_views: list("llm_views") as Finding["llm_views"],
    cves: list("cves") as string[],
    confidence: (typeof candidate.confidence === "object" && candidate.confidence !== null
      ? candidate.confidence
      : { rule: null, llm_verbalized: null, provider_agreement: null, self_consistency: null, calibrated: null }) as Finding["confidence"],
  };
}

/**
 * Follows a run's event stream and folds it into the progress matrix. The server replays
 * a run's history on connect, so a finished run still yields its full matrix. When the
 * run finishes (or the stream ends without saying so) the run's status and findings are
 * fetched again, which covers a run that finished while the page was disconnected.
 */
export function useRunProgress(runId: string): RunProgressState {
  const client = useClient();
  const queryClient = useQueryClient();
  const [progress, setProgress] = useState(() => RunProgress.empty(runId));
  const [stream, setStream] = useState<StreamStatus>("connecting");
  const [liveFindings, setLiveFindings] = useState<Finding[]>([]);
  const [shownRun, setShownRun] = useState(runId);

  // A new run replays from its first event, so start over from an empty matrix.
  if (shownRun !== runId) {
    setShownRun(runId);
    setProgress(RunProgress.empty(runId));
    setStream("connecting");
    setLiveFindings([]);
  }

  useEffect(() => {
    const seen = new Set<string>();

    const refresh = () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.run(runId) });
      void queryClient.invalidateQueries({ queryKey: queryKeys.findings(runId) });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runs });
    };
    const stop = new RunEventStream(client, runId).start(
      (event) => {
        setProgress((current) => current.apply(event));
        if (event.kind === "finding") {
          const finding = findingFromEvent(event);
          if (finding && !seen.has(finding.fingerprint)) {
            seen.add(finding.fingerprint);
            setLiveFindings((current) => [...current, finding]);
          }
        }
        if (event.kind === "run_finished") refresh();
      },
      (status) => {
        setStream(status);
        if (status === "closed" || status === "failed") refresh();
      },
    );
    return stop;
  }, [client, queryClient, runId]);

  return { progress, stream, liveFindings };
}
