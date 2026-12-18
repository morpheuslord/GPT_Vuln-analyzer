/**
 * Timestamps from the API (ISO 8601, UTC) shown in the reader's own time zone. A value
 * that does not parse is shown as the server sent it rather than as "Invalid Date".
 */
export class Timestamp {
  private static readonly full = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
  private static readonly clock = new Intl.DateTimeFormat(undefined, { timeStyle: "medium" });

  static parse(value: string | null | undefined): Date | null {
    if (!value) return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  /** "16 Dec 2026, 14:02:11" in the reader's locale. */
  static format(value: string | null | undefined): string {
    const date = Timestamp.parse(value);
    if (date) return Timestamp.full.format(date);
    return value ? String(value).slice(0, 64) : "Not yet";
  }

  /** Just the time of day, for today's events. */
  static clockTime(value: string | null | undefined): string {
    const date = Timestamp.parse(value);
    return date ? Timestamp.clock.format(date) : Timestamp.format(value);
  }

  /** "7 min 36 s" between two timestamps, or null when either is missing. */
  static duration(start: string | null | undefined, end: string | null | undefined): string | null {
    const from = Timestamp.parse(start);
    const to = Timestamp.parse(end);
    if (!from || !to) return null;
    const seconds = Math.max(0, Math.round((to.getTime() - from.getTime()) / 1000));
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const rest = seconds % 60;
    if (hours) return `${hours} h ${minutes} min`;
    if (minutes) return `${minutes} min ${rest} s`;
    return `${rest} s`;
  }
}
