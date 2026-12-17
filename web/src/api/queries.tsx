import { keepPreviousData, QueryClient, useQueries, useQuery } from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";

import { GvaClient } from "./client";
import type { DiffFilter, Finding, RunKind, RunState } from "./contract";
import { ApiError } from "./errors";

const ClientContext = createContext<GvaClient | null>(null);

export function ClientProvider({ client, children }: { client: GvaClient; children: ReactNode }) {
  return <ClientContext.Provider value={client}>{children}</ClientContext.Provider>;
}

/** The one `GvaClient` of the app. */
export function useClient(): GvaClient {
  const client = useContext(ClientContext);
  if (!client) throw new Error("useClient needs a <ClientProvider> above it.");
  return client;
}

/** Query keys in one place so invalidation never misses a spelling. */
export const queryKeys = {
  health: ["health"] as const,
  tools: ["tools"] as const,
  runs: ["runs"] as const,
  runsPage: (state: RunState | "", kind: RunKind | "", limit: number) => ["runs", state, kind, limit] as const,
  run: (id: string) => ["run", id] as const,
  findings: (id: string) => ["run", id, "findings"] as const,
  diff: (id: string, filter: DiffFilter) => ["run", id, "diff", filter] as const,
};

export const ACTIVE_STATES: readonly RunState[] = ["queued", "running"];
export const DIFF_FILTERS: readonly DiffFilter[] = ["new", "resolved", "unchanged"];

/** Shared query defaults: client errors are final, network and server errors retry twice. */
export function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: (count, error) => count < 2 && (!(error instanceof ApiError) || error.isRetryable()),
        refetchOnWindowFocus: false,
        staleTime: 5_000,
      },
      mutations: { retry: false },
    },
  });
}

export function useHealth() {
  const client = useClient();
  return useQuery({ queryKey: queryKeys.health, queryFn: ({ signal }) => client.health(signal), staleTime: 30_000 });
}

export function useTools() {
  const client = useClient();
  return useQuery({ queryKey: queryKeys.tools, queryFn: ({ signal }) => client.listTools(signal), staleTime: 60_000 });
}

/** The newest 200 runs. `enabled` lets a closed palette skip the request until it opens. */
export function useRuns(enabled = true) {
  const client = useClient();
  return useQuery({ queryKey: queryKeys.runs, queryFn: ({ signal }) => client.listRuns({ limit: 200 }, signal), enabled });
}

/**
 * The newest `limit` runs matching the filters, for the Runs page. Growing `limit` loads
 * older runs; the previous list stays on screen while the longer one loads.
 */
export function useRunsPage(state: RunState | "", kind: RunKind | "", limit: number) {
  const client = useClient();
  return useQuery({
    queryKey: queryKeys.runsPage(state, kind, limit),
    queryFn: ({ signal }) =>
      client.listRuns({ state: state || undefined, kind: kind || undefined, limit }, signal),
    placeholderData: keepPreviousData,
    refetchInterval: (query) => (query.state.data?.some((run) => ACTIVE_STATES.includes(run.state)) ? 5_000 : false),
  });
}

/** A run's status, polled every 2 s while it is queued or running. */
export function useRun(runId: string) {
  const client = useClient();
  return useQuery({
    queryKey: queryKeys.run(runId),
    queryFn: ({ signal }) => client.getRun(runId, signal),
    refetchInterval: (query) => (query.state.data && ACTIVE_STATES.includes(query.state.data.state) ? 2_000 : false),
  });
}

/** All findings and hypotheses of a finished run. The API answers 409 while it runs. */
export function useRunFindings(runId: string, finished: boolean) {
  const client = useClient();
  return useQuery({
    queryKey: queryKeys.findings(runId),
    queryFn: ({ signal }) => client.allRunFindings(runId, { include_hypotheses: true }, 20_000, signal),
    enabled: finished,
    staleTime: Infinity,
  });
}

export interface RunDiffResult {
  groups: Record<DiffFilter, Finding[]>;
  isPending: boolean;
  error: ApiError | Error | null;
}

/** New, resolved and unchanged findings of a run compared with the previous run of the same name. */
export function useRunDiff(runId: string | null): RunDiffResult {
  const client = useClient();
  return useQueries({
    queries: DIFF_FILTERS.map((filter) => ({
      queryKey: queryKeys.diff(runId ?? "", filter),
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        client.allRunFindings(runId ?? "", { diff: filter }, 20_000, signal),
      enabled: Boolean(runId),
      staleTime: Infinity,
    })),
    combine: (results) => ({
      groups: {
        new: results[0]?.data?.items ?? [],
        resolved: results[1]?.data?.items ?? [],
        unchanged: results[2]?.data?.items ?? [],
      },
      isPending: Boolean(runId) && results.some((result) => result.isPending),
      error: results.find((result) => result.error)?.error ?? null,
    }),
  });
}
