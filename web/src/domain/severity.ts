export type SeverityKey = "info" | "low" | "medium" | "high" | "critical" | "unknown";

export interface SeverityLevel {
  /** 0 (info) to 4 (critical); -1 for a value this build does not know, which sorts last. */
  rank: number;
  key: SeverityKey;
  label: string;
}

const LEVELS: readonly SeverityLevel[] = [
  { rank: 0, key: "info", label: "Info" },
  { rank: 1, key: "low", label: "Low" },
  { rank: 2, key: "medium", label: "Medium" },
  { rank: 3, key: "high", label: "High" },
  { rank: 4, key: "critical", label: "Critical" },
];

const UNKNOWN: SeverityLevel = { rank: -1, key: "unknown", label: "Unknown" };

/**
 * The one severity scale (info < low < medium < high < critical). The API sends the
 * integer 0-4; names are accepted too so filters and URLs can use words. The UI never
 * computes a severity, it only names and orders the one the server sent.
 */
export class SeverityScale {
  static readonly LEVELS = LEVELS;

  static of(value: unknown): SeverityLevel {
    if (typeof value === "number" && Number.isInteger(value)) return LEVELS[value] ?? UNKNOWN;
    if (typeof value === "string") {
      const key = value.trim().toLowerCase();
      return LEVELS.find((level) => level.key === key) ?? UNKNOWN;
    }
    return UNKNOWN;
  }

  /** Sort comparator: most severe first, unknown last. */
  static compare(a: unknown, b: unknown): number {
    return SeverityScale.of(b).rank - SeverityScale.of(a).rank;
  }
}
