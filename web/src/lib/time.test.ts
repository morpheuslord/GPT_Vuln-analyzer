import { describe, expect, it } from "vitest";

import { Timestamp } from "./time";

describe("Timestamp.short", () => {
  // Local times without a zone, so the test reads the same wherever it runs.
  const now = new Date("2026-12-16T15:00:00");

  it("names today and yesterday by the calendar day, not by hours", () => {
    expect(Timestamp.short("2026-12-16T00:05:00", now)).toMatch(/^Today, /);
    expect(Timestamp.short("2026-12-15T23:55:00", now)).toMatch(/^Yesterday, /);
  });

  it("gives older and future days their date", () => {
    expect(Timestamp.short("2026-12-14T09:12:00", now)).toMatch(/14.*2026|2026.*14/);
    expect(Timestamp.short("2026-12-17T09:12:00", now)).toMatch(/17.*2026|2026.*17/);
  });

  it("falls back like the full format for a missing or broken value", () => {
    expect(Timestamp.short(null, now)).toBe("Not yet");
    expect(Timestamp.short("soon", now)).toBe("soon");
  });
});
