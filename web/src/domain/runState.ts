export type RunStateKey = "queued" | "running" | "succeeded" | "failed" | "unknown";

const WORDS: Record<RunStateKey, string> = {
  queued: "Queued",
  running: "Running",
  succeeded: "Finished",
  failed: "Failed",
  unknown: "Unknown state",
};

/** The one wording for a run's state. A state from a newer server reads as "Unknown state". */
export class RunStateInfo {
  private constructor(
    readonly key: RunStateKey,
    readonly label: string,
  ) {}

  static of(state: unknown): RunStateInfo {
    const key = typeof state === "string" && Object.hasOwn(WORDS, state) ? (state as RunStateKey) : "unknown";
    return new RunStateInfo(key, WORDS[key]);
  }
}
