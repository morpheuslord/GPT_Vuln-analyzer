import { describe, expect, it } from "vitest";

import { DIFF } from "@/mocks/fixtures";

import { RunDiff } from "./diff";

describe("RunDiff", () => {
  it("orders groups new, resolved, unchanged with counts", () => {
    const diff = new RunDiff(DIFF);
    expect(diff.groups().map((g) => [g.key, g.label, g.findings.length])).toEqual([
      ["new", "New", 2],
      ["resolved", "Resolved", 1],
      ["unchanged", "Unchanged", 5],
    ]);
    expect(diff.total()).toBe(8);
    expect(diff.isQuiet()).toBe(false);
  });

  it("sorts inside each group like the ledger", () => {
    expect(new RunDiff(DIFF).groups()[0]!.findings[0]!.state).toBe("CONFLICT");
  });

  it("is quiet when nothing is new or resolved", () => {
    const diff = new RunDiff({ new: [], resolved: [], unchanged: DIFF.unchanged });
    expect(diff.isQuiet()).toBe(true);
  });

  it("handles an empty diff", () => {
    const diff = new RunDiff({ new: [], resolved: [], unchanged: [] });
    expect(diff.total()).toBe(0);
    expect(diff.isQuiet()).toBe(true);
  });
});
